//! Development Aptos chain: accounts with sequence numbers, authentication
//! keys and APT balances, a mempool, blocks that each open with a block
//! metadata version, ledger timestamps, and evidence in the item formats of
//! `oic-adapter-aptos`.
//!
//! ## How to use it
//!
//! ```
//! use oic_chain_simulator::aptos::*;
//! use oic_chain_simulator::SimClock;
//! let sim = AptosSimulator::new(AptosSimConfig::with_seed([1; 32]), SimClock::default()).unwrap();
//! let alice = [0xaa; 32];
//! let id = sim.fund(&alice, 5_000_000).unwrap(); // a real signed 0x1::aptos_account::transfer
//! sim.produce_block().unwrap();                  // commits it at the next ledger version
//! assert_eq!(sim.balance(&alice), 5_000_000);
//! assert!(sim.tx_result(&id).unwrap().unwrap().success);
//! let ev = sim.evidence(&AptosEvidenceQuery::latest().account(alice)).unwrap();
//! assert_eq!(ev.state, sim.head()); // anchored at a ledger version, not a block height
//! ```
//!
//! Two kinds of position exist, as on Aptos. Evidence and
//! [`AptosSimulator::head`] / [`AptosSimulator::finalized`] are anchored at
//! the **ledger version** of the last transaction in a block (what the
//! adapter compares transaction versions against).
//! [`AptosSimulator::head_block`], [`AptosSimulator::finalized_block`],
//! [`AptosSimulator::block`] and [`AptosSimulator::balance_at`] use **block
//! heights** (what an indexer scans).
//!
//! [`AptosSimulator::submit`] is mempool admission: it decodes the adapter's
//! `SignedTransaction` (Ed25519 authenticator only; fee payer, multi-agent
//! and multisig authenticators are refused as unsupported), executes only
//! `0x1::aptos_account::transfer`, and requires the configured chain id, an
//! existing sender whose on-chain authentication key is the signer's, a
//! valid signature over the signing message, the next sequence number
//! (counting queued transactions), a gas unit price at least the minimum,
//! a balance covering `max_gas_amount * gas_unit_price` for every queued
//! transaction, and an expiration after the head ledger timestamp. Replays
//! and stale sequence numbers are `ResourceConflict`.
//!
//! [`AptosSimulator::produce_block`] stamps the block with the clock, then
//! discards queued transactions that expired (`expiration <= timestamp`),
//! whose sequence no longer matches, or whose authentication key was
//! rotated; every other one gets the next version, pays
//! `gas_used * gas_unit_price`, bumps the sequence number, and on success
//! moves the amount (creating the recipient account). It fails (charging
//! gas) when `max_gas_amount < GAS_UNITS_PER_TRANSFER` or the balance cannot
//! cover amount plus gas. Blocks are final; `finality_lag` holds the
//! `finalized` view that many blocks behind the head.

use crate::clock::SimClock;
use crate::{lock, EVIDENCE_MAX_STALENESS_SECONDS, PROFILE_MAX_EVIDENCE_AGE_SECONDS, VERIFIER_VERSION};
use ed25519_dalek::{Signer, SigningKey};
use oic_adapter_api::ChainProfile;
use oic_adapter_aptos::evidence::*;
use oic_adapter_aptos::tx::*;
use oic_adapter_aptos::{AptosNetworkBinding, ADAPTER_ID, VERSION_RAW_TRANSACTION};
use oic_domain_types::*;
use std::collections::BTreeMap;
use std::sync::Mutex;

/// `chain_profile_id` of [`AptosSimulator::profile`] and of every bundle it produces.
pub const CHAIN_PROFILE_ID: &str = "aptos-devsim-v1";
/// `network_id` of the profile and of every bundle.
pub const NETWORK_ID: &str = "aptos-devsim";
/// The honest evidence source.
pub const SOURCE_ID: &str = "devsim-aptos";
/// Gas units one `aptos_account::transfer` uses.
pub const GAS_UNITS_PER_TRANSFER: u64 = 20;
/// Base units the faucet account holds at genesis; [`AptosSimulator::fund`] spends from it.
pub const FAUCET_GENESIS_BALANCE: u64 = 1_000_000_000_000_000;

/// Simulator configuration. Use [`AptosSimConfig::with_seed`] and override fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AptosSimConfig {
    /// Seeds the faucet key and the genesis.
    pub seed: [u8; 32],
    /// Chain id signed into every transaction.
    pub chain_id: u8,
    /// Mempool minimum and the `gas_unit_price` evidence item.
    pub gas_unit_price: u64,
    /// `max_gas_amount` evidence item the builder writes.
    pub max_gas_amount: u64,
    /// `max_expiration_secs` of the profile's network binding.
    pub max_expiration_secs: u64,
    /// Blocks the `finalized` view trails the head (0 = final at once).
    pub finality_lag: u64,
}

impl AptosSimConfig {
    /// Defaults for a simulator whose keys and genesis derive from `seed`; override fields before [`AptosSimulator::new`].
    pub fn with_seed(seed: [u8; 32]) -> Self {
        AptosSimConfig { seed, chain_id: 4, gas_unit_price: 100, max_gas_amount: 2_000, max_expiration_secs: 600, finality_lag: 1 }
    }
}

/// One account: sequence number, authentication key, APT balance in octas.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AptosAccount {
    /// Next sequence number.
    pub sequence_number: u64,
    /// Current authentication key (changes on rotation).
    pub authentication_key: [u8; 32],
    /// APT balance, in octas.
    pub balance: u64,
}

/// A committed user transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AptosTxRecord {
    /// Transaction hash.
    pub hash: [u8; 32],
    /// Ledger version it was committed at.
    pub version: u64,
    /// Sender address.
    pub sender: [u8; 32],
    /// Recipient address.
    pub recipient: [u8; 32],
    /// Octas moved: the requested amount on success, otherwise 0.
    pub amount: u64,
    /// Gas units used.
    pub gas_used: u64,
    /// Octas per gas unit.
    pub gas_unit_price: u64,
    /// Whether execution succeeded.
    pub success: bool,
}

impl AptosTxRecord {
    /// The record's [`ChainTxId`], as `submit` returned it.
    pub fn tx_id(&self) -> ChainTxId {
        tx_id(&self.hash)
    }
    /// `gas_used * gas_unit_price`, the octas charged to the sender.
    pub fn fee(&self) -> u64 {
        self.gas_used * self.gas_unit_price
    }
}

/// A block: its metadata transaction takes `first_version`, user transactions follow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AptosBlock {
    /// Block height.
    pub height: u64,
    /// Block hash.
    pub hash: [u8; 32],
    /// Parent block hash.
    pub parent_hash: [u8; 32],
    /// Ledger timestamp of the block.
    pub timestamp: UnixSeconds,
    /// Version of the block's metadata transaction.
    pub first_version: u64,
    /// Version of its last transaction.
    pub last_version: u64,
    /// User transactions, in order.
    pub transactions: Vec<AptosTxRecord>,
}

/// Transaction hash as Aptos prints it: `0x` + lowercase hex.
pub fn tx_id(hash: &[u8; 32]) -> ChainTxId {
    ChainTxId::unchecked(format!("0x{}", hex::encode(hash)))
}

/// Inverse of [`tx_id`]; `InvalidRequest` unless `0x` + 64 lowercase hex.
pub fn parse_tx_id(id: &ChainTxId) -> OicResult<[u8; 32]> {
    let s = id.as_str().strip_prefix("0x").filter(|s| s.len() == 64 && !s.bytes().any(|b| b.is_ascii_uppercase()));
    s.and_then(|s| hex::decode(s).ok()).and_then(|v| v.try_into().ok()).ok_or_else(|| OicError::invalid_request("Aptos tx id must be 0x + 64 lowercase hex"))
}

/// The sender of signed transaction bytes, without verifying anything.
/// Clients use it to ask for the sender's `account:` item.
pub fn sender_of(signed_bytes: &[u8]) -> OicResult<[u8; 32]> {
    Ok(SignedTransaction::decode(signed_bytes)?.1.sender)
}

#[derive(Clone)]
struct Pending {
    hash: [u8; 32],
    raw: RawTransaction,
    auth_key: [u8; 32],
    to: [u8; 32],
    amount: u64,
}

/// Which view of the chain an evidence bundle is anchored at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AptosCommitment {
    Latest,
    Finalized,
}

/// What to put in an evidence bundle beyond the always-present items
/// (`chain_id`, `ledger_timestamp`, `gas_unit_price`, `max_gas_amount`).
#[derive(Clone, Debug)]
pub struct AptosEvidenceQuery {
    commitment: AptosCommitment,
    accounts: Vec<[u8; 32]>,
    txs: Vec<[u8; 32]>,
    signed: Vec<(String, u32, Vec<u8>)>,
}

impl AptosEvidenceQuery {
    /// Anchored at the head block's last version.
    pub fn latest() -> Self {
        AptosEvidenceQuery { commitment: AptosCommitment::Latest, accounts: vec![], txs: vec![], signed: vec![] }
    }
    /// Anchored at the finalized block's last version.
    pub fn finalized() -> Self {
        AptosEvidenceQuery { commitment: AptosCommitment::Finalized, ..Self::latest() }
    }
    /// Add `account:0x<addr>` (omitted while the account does not exist).
    pub fn account(mut self, a: [u8; 32]) -> Self {
        self.accounts.push(a);
        self
    }
    /// Add `tx:0x<hash>`: `Committed` when committed at or below the view, else `NotFound`.
    pub fn tx(mut self, h: [u8; 32]) -> Self {
        self.txs.push(h);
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

struct Inner {
    cfg: AptosSimConfig,
    accounts: BTreeMap<[u8; 32], AptosAccount>,
    snapshots: Vec<BTreeMap<[u8; 32], AptosAccount>>,
    blocks: Vec<AptosBlock>,
    queue: Vec<Pending>,
    index: BTreeMap<[u8; 32], (u64, usize)>,
    dropped: BTreeMap<[u8; 32], String>,
    lies: BTreeMap<String, BTreeMap<[u8; 32], TxLookup>>,
}

impl Inner {
    fn head(&self) -> &AptosBlock {
        self.blocks.last().expect("genesis")
    }

    fn finalized_height(&self) -> u64 {
        self.head().height.saturating_sub(self.cfg.finality_lag)
    }

    fn admit(&mut self, bytes: &[u8]) -> OicResult<[u8; 32]> {
        let (st, raw) = SignedTransaction::decode(bytes)?;
        let (to, amount) = raw.payload.apt_transfer_args()?;
        let hash = transaction_hash(bytes);
        if self.index.contains_key(&hash) || self.queue.iter().any(|p| p.hash == hash) {
            return Err(OicError::resource_conflict("transaction already in the mempool or committed"));
        }
        if raw.chain_id != self.cfg.chain_id {
            return Err(OicError::invalid_request(format!("BAD_CHAIN_ID: transaction is for chain {}, this is chain {}", raw.chain_id, self.cfg.chain_id)));
        }
        let acct = self.accounts.get(&raw.sender).ok_or_else(|| OicError::invalid_request("SENDING_ACCOUNT_DOES_NOT_EXIST"))?.clone();
        let auth_key = ed25519_authentication_key(&st.public_key);
        if auth_key != acct.authentication_key {
            return Err(OicError::invalid_signature("INVALID_AUTH_KEY: the signer is not the account's authentication key"));
        }
        oic_adapter_aptos::verify_signature(&st.public_key, &st.raw_bcs, &st.signature)?;
        let queued: Vec<&Pending> = self.queue.iter().filter(|p| p.raw.sender == raw.sender).collect();
        let expected = acct.sequence_number + queued.len() as u64;
        if raw.sequence_number != expected {
            return Err(OicError::resource_conflict(format!("SEQUENCE_NUMBER mismatch: expected {expected}, got {}", raw.sequence_number)));
        }
        if raw.gas_unit_price < self.cfg.gas_unit_price {
            return Err(OicError::invalid_request(format!("GAS_UNIT_PRICE_BELOW_MIN_BOUND: {} < {}", raw.gas_unit_price, self.cfg.gas_unit_price)));
        }
        let max_fee = |r: &RawTransaction| r.max_gas_amount as u128 * r.gas_unit_price as u128;
        let reserved: u128 = queued.iter().map(|p| max_fee(&p.raw)).sum::<u128>() + max_fee(&raw);
        if reserved > acct.balance as u128 {
            return Err(OicError::invalid_request("INSUFFICIENT_BALANCE_FOR_TRANSACTION_FEE"));
        }
        if raw.expiration_timestamp_secs <= self.head().timestamp.0 {
            return Err(OicError::invalid_request("TRANSACTION_EXPIRED"));
        }
        self.queue.push(Pending { hash, raw, auth_key, to, amount });
        Ok(hash)
    }

    fn produce(&mut self, now: UnixSeconds) -> AptosBlock {
        let height = self.head().height + 1;
        let first_version = self.head().last_version + 1;
        let mut version = first_version;
        let mut records = Vec::new();
        for p in std::mem::take(&mut self.queue) {
            let Some(acct) = self.accounts.get_mut(&p.raw.sender) else { continue };
            let why = if p.raw.expiration_timestamp_secs <= now.0 {
                Some("expired")
            } else if acct.sequence_number != p.raw.sequence_number {
                Some("sequence number no longer matches")
            } else if acct.authentication_key != p.auth_key {
                Some("authentication key rotated")
            } else {
                None
            };
            if let Some(why) = why {
                self.dropped.insert(p.hash, why.to_string());
                continue;
            }
            version += 1;
            let price = p.raw.gas_unit_price;
            let (gas_used, moved) = if p.raw.max_gas_amount < GAS_UNITS_PER_TRANSFER {
                (p.raw.max_gas_amount, 0)
            } else if (acct.balance as u128) < p.amount as u128 + (GAS_UNITS_PER_TRANSFER * price) as u128 {
                (GAS_UNITS_PER_TRANSFER, 0)
            } else {
                (GAS_UNITS_PER_TRANSFER, p.amount)
            };
            acct.balance -= (gas_used * price).min(acct.balance) + moved;
            acct.sequence_number += 1;
            if moved > 0 {
                let to = self.accounts.entry(p.to).or_insert(AptosAccount { sequence_number: 0, authentication_key: p.to, balance: 0 });
                to.balance += moved;
            }
            self.index.insert(p.hash, (height, records.len()));
            records.push(AptosTxRecord {
                hash: p.hash,
                version,
                sender: p.raw.sender,
                recipient: p.to,
                amount: moved,
                gas_used,
                gas_unit_price: price,
                success: moved > 0,
            });
        }
        let parent = self.head().hash;
        let ids: Vec<&[u8]> = records.iter().map(|r| r.hash.as_slice()).collect();
        let block = AptosBlock {
            height,
            hash: crate::block_hash(&parent, height, &ids, 0),
            parent_hash: parent,
            timestamp: now,
            first_version,
            last_version: version,
            transactions: records,
        };
        self.blocks.push(block.clone());
        self.snapshots.push(self.accounts.clone());
        block
    }

    fn lookup(&self, view: u64, h: &[u8; 32]) -> TxLookup {
        match self.index.get(h) {
            Some(&(height, i)) if height <= view => {
                let b = &self.blocks[height as usize];
                let r = &b.transactions[i];
                TxLookup::Committed(TxObservation { version: r.version, block_hash: Bytes(b.hash.to_vec()), success: r.success, gas_used: r.gas_used, gas_unit_price: r.gas_unit_price, storage_refund: 0 })
            }
            _ => TxLookup::NotFound,
        }
    }

    fn bundle(&self, source: &EvidenceSourceId, q: &AptosEvidenceQuery, now: UnixSeconds) -> OicResult<EvidenceBundle> {
        let (view, label) = match q.commitment {
            AptosCommitment::Latest => (self.head().height, COMMITMENT_LATEST),
            AptosCommitment::Finalized => (self.finalized_height(), COMMITMENT_FINALIZED),
        };
        let block = &self.blocks[view as usize];
        let snap = &self.snapshots[view as usize];
        let canon = |v: &dyn erased::Canon| v.bytes();
        let mut items = BTreeMap::new();
        items.insert(KEY_CHAIN_ID.to_string(), Bytes(vec![self.cfg.chain_id]));
        items.insert(KEY_LEDGER_TIMESTAMP.to_string(), Bytes(block.timestamp.0.to_be_bytes().to_vec()));
        items.insert(KEY_GAS_UNIT_PRICE.to_string(), Bytes(self.cfg.gas_unit_price.to_be_bytes().to_vec()));
        items.insert(KEY_MAX_GAS_AMOUNT.to_string(), Bytes(self.cfg.max_gas_amount.to_be_bytes().to_vec()));
        for a in &q.accounts {
            if let Some(acct) = snap.get(a) {
                let ev = AccountEvidence { sequence_number: acct.sequence_number, authentication_key: Bytes(acct.authentication_key.to_vec()) };
                items.insert(account_key(a), canon(&ev)?);
            }
        }
        let lies = self.lies.get(source.as_str());
        for h in &q.txs {
            let l = lies.and_then(|l| l.get(h)).cloned().unwrap_or_else(|| self.lookup(view, h));
            items.insert(tx_key(h), canon(&l)?);
        }
        for (c, rev, bytes) in &q.signed {
            SignedTransaction::decode(bytes)?;
            items.insert(signed_tx_key(c, *rev), Bytes(bytes.clone()));
        }
        Ok(EvidenceBundle { attestations: Vec::new(),
            chain_profile_id: ChainProfileId::unchecked(CHAIN_PROFILE_ID),
            network_id: NetworkId::unchecked(NETWORK_ID),
            state: StateReference { height: block.last_version, hash: Bytes(block.hash.to_vec()), commitment: label.to_string() },
            sources: vec![source.clone()],
            trust_level: EvidenceTrustLevel::DevelopmentSimulator,
            observed_at: now,
            max_staleness_seconds: EVIDENCE_MAX_STALENESS_SECONDS,
            verifier_version: VERIFIER_VERSION.to_string(),
            items,
        })
    }

    fn version_ref(&self, height: u64, commitment: &str) -> StateReference {
        let b = &self.blocks[height as usize];
        StateReference { height: b.last_version, hash: Bytes(b.hash.to_vec()), commitment: commitment.to_string() }
    }

    fn block_ref(&self, height: u64, commitment: &str) -> StateReference {
        let b = &self.blocks[height as usize];
        StateReference { height: b.height, hash: Bytes(b.hash.to_vec()), commitment: commitment.to_string() }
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

/// Simulated Aptos network. `Send + Sync`; share it with `Arc`.
pub struct AptosSimulator {
    inner: Mutex<Inner>,
    clock: SimClock,
    faucet: SigningKey,
}

impl AptosSimulator {
    /// Block 0 is genesis at version 0; the faucet account holds
    /// [`FAUCET_GENESIS_BALANCE`]. `InvalidRequest` when the chain id, gas
    /// unit price, max gas amount or expiration window is zero.
    pub fn new(cfg: AptosSimConfig, clock: SimClock) -> OicResult<Self> {
        if cfg.chain_id == 0 || cfg.gas_unit_price == 0 || cfg.max_gas_amount == 0 || cfg.max_expiration_secs == 0 {
            return Err(OicError::invalid_request("chain_id, gas_unit_price, max_gas_amount and max_expiration_secs must be non-zero"));
        }
        let faucet = SigningKey::from_bytes(&crate::sha256_parts(&[b"oic-devsim-aptos-faucet", &cfg.seed]));
        let fa = ed25519_authentication_key(&faucet.verifying_key().to_bytes());
        let mut accounts = BTreeMap::new();
        accounts.insert(fa, AptosAccount { sequence_number: 0, authentication_key: fa, balance: FAUCET_GENESIS_BALANCE });
        let parent = crate::sha256_parts(&[b"oic-devsim-aptos-genesis", &cfg.seed]);
        let genesis = AptosBlock {
            height: 0,
            hash: crate::block_hash(&parent, 0, &[], 0),
            parent_hash: parent,
            timestamp: clock.now(),
            first_version: 0,
            last_version: 0,
            transactions: vec![],
        };
        let inner = Inner {
            cfg,
            snapshots: vec![accounts.clone()],
            accounts,
            blocks: vec![genesis],
            queue: vec![],
            index: BTreeMap::new(),
            dropped: BTreeMap::new(),
            lies: BTreeMap::new(),
        };
        Ok(AptosSimulator { inner: Mutex::new(inner), clock, faucet })
    }

    /// The configuration the simulator was built with.
    pub fn config(&self) -> AptosSimConfig {
        lock(&self.inner).cfg.clone()
    }

    /// The shared clock; advance it to move ledger time and evidence `observed_at`.
    pub fn clock(&self) -> &SimClock {
        &self.clock
    }

    /// The enrolled development profile (`finality_depth` 0: blocks are final).
    pub fn profile(&self) -> ChainProfile {
        let cfg = self.config();
        let binding = AptosNetworkBinding { chain_id: cfg.chain_id, max_expiration_secs: cfg.max_expiration_secs };
        ChainProfile { evidence_sources: Vec::new(),
            chain_profile_id: ChainProfileId::unchecked(CHAIN_PROFILE_ID),
            adapter_id: AdapterId::unchecked(ADAPTER_ID),
            network_id: NetworkId::unchecked(NETWORK_ID),
            network_binding: binding.to_profile_bytes().expect("binding encodes"),
            display_name: "OIC Aptos development simulator — DEVELOPMENT ONLY".to_string(),
            accepted_versions: vec![VERSION_RAW_TRANSACTION.to_string()],
            finality_commitment: COMMITMENT_FINALIZED.to_string(),
            finality_depth: 0,
            max_evidence_age_seconds: PROFILE_MAX_EVIDENCE_AGE_SECONDS,
            accepted_trust_levels: vec![EvidenceTrustLevel::DevelopmentSimulator],
        }
    }

    /// Address of the faucet account that [`AptosSimulator::fund`] spends from.
    pub fn faucet_address(&self) -> [u8; 32] {
        ed25519_authentication_key(&self.faucet.verifying_key().to_bytes())
    }

    /// Send `amount` octas from the faucet with a real signed
    /// `0x1::aptos_account::transfer` through the mempool; [`Self::produce_block`]
    /// commits it and creates `to` if needed.
    pub fn fund(&self, to: &[u8; 32], amount: u64) -> OicResult<ChainTxId> {
        let mut g = lock(&self.inner);
        let from = self.faucet_address();
        let pending = g.queue.iter().filter(|p| p.raw.sender == from).count() as u64;
        let raw = RawTransaction {
            sender: from,
            sequence_number: g.accounts[&from].sequence_number + pending,
            payload: EntryFunction::apt_transfer(to, amount),
            max_gas_amount: GAS_UNITS_PER_TRANSFER,
            gas_unit_price: g.cfg.gas_unit_price,
            expiration_timestamp_secs: g.head().timestamp.0.max(self.clock.now().0) + g.cfg.max_expiration_secs,
            chain_id: g.cfg.chain_id,
        };
        let raw_bcs = raw.encode();
        let signature = self.faucet.sign(&signing_message(&raw_bcs)).to_bytes();
        let bytes = SignedTransaction { raw_bcs, public_key: self.faucet.verifying_key().to_bytes(), signature }.encode();
        g.admit(&bytes).map(|h| tx_id(&h))
    }

    /// Admit signed transaction bytes to the mempool. `Ok` is admission, not commitment.
    pub fn submit(&self, signed_bytes: &[u8]) -> OicResult<ChainTxId> {
        lock(&self.inner).admit(signed_bytes).map(|h| tx_id(&h))
    }

    /// Commit the next block at the clock's time with every admissible queued transaction.
    pub fn produce_block(&self) -> OicResult<AptosBlock> {
        let now = self.clock.now();
        let mut g = lock(&self.inner);
        if now < g.head().timestamp {
            return Err(OicError::invalid_request("the clock moved backwards"));
        }
        Ok(g.produce(now))
    }

    /// [`Self::produce_block`] `n` times; returns the blocks in order.
    pub fn produce_blocks(&self, n: u64) -> OicResult<Vec<AptosBlock>> {
        (0..n).map(|_| self.produce_block()).collect()
    }

    /// Replace an account's authentication key (what
    /// `0x1::account::rotate_authentication_key` does), effective in the next
    /// block. `InvalidRequest` for an unknown account.
    pub fn rotate_authentication_key(&self, account: &[u8; 32], new_key: [u8; 32]) -> OicResult<()> {
        let mut g = lock(&self.inner);
        let a = g.accounts.get_mut(account).ok_or_else(|| OicError::invalid_request("unknown account"))?;
        a.authentication_key = new_key;
        Ok(())
    }

    /// Head as a ledger version (evidence anchor).
    pub fn head(&self) -> StateReference {
        let g = lock(&self.inner);
        g.version_ref(g.head().height, COMMITMENT_LATEST)
    }

    /// Finalized view as a ledger version (evidence anchor).
    pub fn finalized(&self) -> StateReference {
        let g = lock(&self.inner);
        g.version_ref(g.finalized_height(), COMMITMENT_FINALIZED)
    }

    /// Head as a block height (indexer cursor).
    pub fn head_block(&self) -> StateReference {
        let g = lock(&self.inner);
        g.block_ref(g.head().height, COMMITMENT_LATEST)
    }

    /// Finalized view as a block height (indexer cursor).
    pub fn finalized_block(&self) -> StateReference {
        let g = lock(&self.inner);
        g.block_ref(g.finalized_height(), COMMITMENT_FINALIZED)
    }

    /// Block at `height`, or `None` above the head.
    pub fn block(&self, height: u64) -> Option<AptosBlock> {
        lock(&self.inner).blocks.get(usize::try_from(height).ok()?).cloned()
    }

    /// Current account state, or `None` before the account is first credited.
    pub fn account(&self, a: &[u8; 32]) -> Option<AptosAccount> {
        lock(&self.inner).accounts.get(a).cloned()
    }

    /// Current APT balance in octas (0 for an absent account).
    pub fn balance(&self, a: &[u8; 32]) -> u64 {
        self.account(a).map_or(0, |a| a.balance)
    }

    /// APT balance at an exact canonical **block height** reference (see
    /// [`Self::finalized_block`]). `StaleEvidence` for a missing or
    /// non-canonical block, `UnsupportedCapability` for any asset but native APT.
    pub fn balance_at(&self, state: &StateReference, a: &[u8; 32], asset: &AssetKind) -> OicResult<Amount> {
        if *asset != AssetKind::Native {
            return Err(OicError::unsupported("Aptos simulator holds only native APT"));
        }
        let g = lock(&self.inner);
        let h = usize::try_from(state.height).map_err(|_| OicError::stale_evidence("height out of range"))?;
        let b = g.blocks.get(h).ok_or_else(|| OicError::stale_evidence("block missing"))?;
        if b.hash.as_slice() != state.hash.as_slice() {
            return Err(OicError::stale_evidence("block is not canonical"));
        }
        Ok(Amount(g.snapshots[h].get(a).map_or(0, |x| x.balance as u128)))
    }

    /// Committed result of a transaction, `None` while queued, discarded or unknown.
    pub fn tx_result(&self, id: &ChainTxId) -> OicResult<Option<AptosTxRecord>> {
        let h = parse_tx_id(id)?;
        let g = lock(&self.inner);
        Ok(g.index.get(&h).map(|&(b, i)| g.blocks[b as usize].transactions[i].clone()))
    }

    /// Why a queued transaction was discarded at block production.
    pub fn dropped_reason(&self, id: &ChainTxId) -> OicResult<Option<String>> {
        let h = parse_tx_id(id)?;
        Ok(lock(&self.inner).dropped.get(&h).cloned())
    }

    /// Evidence from the honest source [`SOURCE_ID`].
    pub fn evidence(&self, q: &AptosEvidenceQuery) -> OicResult<EvidenceBundle> {
        self.evidence_from(&EvidenceSourceId::unchecked(SOURCE_ID), q)
    }

    /// Evidence as reported by `source`, honest except for [`Self::set_lie`] overrides.
    pub fn evidence_from(&self, source: &EvidenceSourceId, q: &AptosEvidenceQuery) -> OicResult<EvidenceBundle> {
        let now = self.clock.now();
        lock(&self.inner).bundle(source, q, now)
    }

    /// Make `source` report `lookup` for `hash` (A30). The honest source refuses.
    pub fn set_lie(&self, source: &EvidenceSourceId, hash: [u8; 32], lookup: TxLookup) -> OicResult<()> {
        if source.as_str() == SOURCE_ID {
            return Err(OicError::invalid_request("the honest simulator source cannot be configured to lie"));
        }
        lock(&self.inner).lies.entry(source.as_str().to_string()).or_default().insert(hash, lookup);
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
        let h = [0x5e; 32];
        assert_eq!(parse_tx_id(&tx_id(&h)).unwrap(), h);
        assert!(parse_tx_id(&ChainTxId::unchecked(hex::encode(h))).is_err());
        assert!(parse_tx_id(&ChainTxId::unchecked(format!("0x{}", hex::encode_upper(h)))).is_err());
    }
}
