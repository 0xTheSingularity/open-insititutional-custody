//! Development Cosmos SDK chain: `x/auth` accounts and `x/bank` balances of
//! one native denom, a CheckTx mempool, CometBFT-style blocks, and evidence
//! in the item formats of `oic-adapter-cosmos`.
//!
//! ## How to use it
//!
//! ```
//! use oic_chain_simulator::cosmos::*;
//! use oic_chain_simulator::SimClock;
//! let sim = CosmosSimulator::new(CosmosSimConfig::with_seed([1; 32]), SimClock::default()).unwrap();
//! let alice = [0xaa; 20];
//! let id = sim.fund(&alice, 5_000_000).unwrap(); // a real signed MsgSend from the faucet
//! sim.produce_block().unwrap();                  // includes it
//! assert_eq!(sim.balance(&alice), 5_000_000);
//! assert_eq!(sim.tx_result(&id).unwrap().unwrap().code, 0);
//! let ev = sim.evidence(&CosmosEvidenceQuery::latest().account(alice)).unwrap();
//! assert_eq!(ev.network_id.as_str(), NETWORK_ID);
//! ```
//!
//! [`CosmosSimulator::submit`] runs CheckTx: it decodes `TxRaw` with the
//! adapter's strict codec, accepts exactly one `MsgSend` of the native denom
//! signed with `SIGN_MODE_DIRECT` by one secp256k1 key, verifies the
//! signature over the `SignDoc` (chain id + the account's number), requires
//! the next sequence (counting the sender's queued transactions), a fee of
//! at least `gas_limit * min_gas_price_milli / 1000` that the sender can pay,
//! and a `timeout_height` above the head. A known hash, a stale or future
//! sequence and an insufficient fee are refused (`ResourceConflict` /
//! `InvalidRequest`). [`CosmosSimulator::produce_block`] (DeliverTx) drops
//! transactions whose timeout passed, charges the fee and bumps the sequence
//! of every included one, and moves funds only on code 0; it records code 11
//! (out of gas, when `gas_limit < GAS_PER_SEND`) and code 5 (insufficient
//! funds). Finality is instant under CometBFT; `finality_lag` holds the
//! `finalized` view that many blocks behind the head so tests can observe
//! `Included` before `Finalized`. There are no reorgs.

use crate::{lock, sha256_parts, EVIDENCE_MAX_STALENESS_SECONDS, PROFILE_MAX_EVIDENCE_AGE_SECONDS, VERIFIER_VERSION};
use crate::clock::SimClock;
use k256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
use oic_adapter_api::ChainProfile;
use oic_adapter_cosmos::evidence::*;
use oic_adapter_cosmos::tx::*;
use oic_adapter_cosmos::{address, CosmosNetworkBinding, ADAPTER_ID, VERSION_SIGN_MODE_DIRECT};
use oic_domain_types::*;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::Mutex;

/// `chain_profile_id` of [`CosmosSimulator::profile`] and of every bundle it produces.
pub const CHAIN_PROFILE_ID: &str = "cosmos-devsim-v1";
/// `network_id` of the profile and of every bundle.
pub const NETWORK_ID: &str = "cosmos-devsim";
/// The honest evidence source.
pub const SOURCE_ID: &str = "devsim-cosmos";
/// Gas a bank send consumes; a smaller `gas_limit` fails with code 11.
pub const GAS_PER_SEND: u64 = 60_000;
/// ABCI code for insufficient funds.
pub const CODE_INSUFFICIENT_FUNDS: u32 = 5;
/// ABCI code for out of gas.
pub const CODE_OUT_OF_GAS: u32 = 11;
/// Base units the faucet account holds at genesis; [`CosmosSimulator::fund`] spends from it.
pub const FAUCET_GENESIS_BALANCE: u128 = 1_000_000_000_000_000;

/// Simulator configuration. Use [`CosmosSimConfig::with_seed`] and override fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CosmosSimConfig {
    /// Seeds the faucet key and the genesis hash.
    pub seed: [u8; 32],
    /// Chain id signed into every `SignDoc`.
    pub chain_id: String,
    /// Address prefix.
    pub bech32_prefix: String,
    /// The one native denom.
    pub denom: String,
    /// Minimum fee per gas unit, in thousandths of a base unit.
    pub min_gas_price_milli: u128,
    /// `gas_limit` evidence item the builder writes into `Fee`.
    pub gas_limit: u64,
    /// `fee_amount` evidence item the builder offers.
    pub fee_amount: u128,
    /// `max_timeout_blocks` of the profile's network binding.
    pub max_timeout_blocks: u64,
    /// Blocks the `finalized` view trails the head (0 = final at once).
    pub finality_lag: u64,
}

impl CosmosSimConfig {
    /// Defaults for a simulator whose keys and genesis derive from `seed`; override fields before [`CosmosSimulator::new`].
    pub fn with_seed(seed: [u8; 32]) -> Self {
        CosmosSimConfig {
            seed,
            chain_id: "oic-devsim-cosmos-1".into(),
            bech32_prefix: "cosmos".into(),
            denom: "ustake".into(),
            min_gas_price_milli: 25,
            gas_limit: 100_000,
            fee_amount: 2_500,
            max_timeout_blocks: 50,
            finality_lag: 1,
        }
    }
}

/// One `x/auth` account with its native balance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CosmosAccount {
    /// `x/auth` account number.
    pub account_number: u64,
    /// Next sequence.
    pub sequence: u64,
    /// Native-denom balance.
    pub balance: u128,
}

/// A committed transaction's outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CosmosTxRecord {
    /// `TxRaw` hash.
    pub hash: [u8; 32],
    /// Sender address bytes.
    pub from: [u8; 20],
    /// Recipient address bytes.
    pub to: [u8; 20],
    /// Amount moved: the requested amount on code 0, otherwise 0.
    pub amount: u128,
    /// Fee charged.
    pub fee: u128,
    /// ABCI result code; 0 is success.
    pub code: u32,
    /// Gas used.
    pub gas_used: u64,
}

impl CosmosTxRecord {
    /// The record's [`ChainTxId`], as `submit` returned it.
    pub fn tx_id(&self) -> ChainTxId {
        tx_id(&self.hash)
    }
}

/// A committed block; indexers scan its transactions for deposits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CosmosBlock {
    /// Block height.
    pub height: u64,
    /// Block hash.
    pub hash: [u8; 32],
    /// Parent block hash.
    pub parent_hash: [u8; 32],
    /// Clock time when it was committed.
    pub timestamp: UnixSeconds,
    /// Committed transactions, in order.
    pub transactions: Vec<CosmosTxRecord>,
}

/// `TxRaw` hash as CometBFT prints it: uppercase hex SHA-256.
pub fn tx_id(hash: &[u8; 32]) -> ChainTxId {
    ChainTxId::unchecked(hex::encode_upper(hash))
}

/// Inverse of [`tx_id`]; `InvalidRequest` unless 64 uppercase hex characters.
pub fn parse_tx_id(id: &ChainTxId) -> OicResult<[u8; 32]> {
    let s = id.as_str();
    if s.len() != 64 || s.bytes().any(|b| b.is_ascii_lowercase()) {
        return Err(OicError::invalid_request("Cosmos tx id must be 64 uppercase hex characters"));
    }
    hex::decode(s).ok().and_then(|v| v.try_into().ok()).ok_or_else(|| OicError::invalid_request("Cosmos tx id must be hex"))
}

/// A parsed bank-send transaction.
struct Parsed {
    hash: [u8; 32],
    from: [u8; 20],
    to: [u8; 20],
    amount: u128,
    fee: u128,
    gas_limit: u64,
    sequence: u64,
    timeout_height: u64,
    pubkey: [u8; 33],
    body_bytes: Vec<u8>,
    auth_info_bytes: Vec<u8>,
    signature: Vec<u8>,
}

/// The sender of a `TxRaw` carrying one `MsgSend`: RIPEMD160(SHA256(signer key)).
/// Clients use it to ask for the sender's `account:` item.
pub fn sender_of(tx_raw: &[u8]) -> OicResult<[u8; 20]> {
    let raw = TxRaw::decode(tx_raw)?;
    let auth = AuthInfo::decode(&raw.auth_info_bytes)?;
    let [signer] = auth.signer_infos.as_slice() else {
        return Err(OicError::unsupported("exactly one signer is supported"));
    };
    let pk = decode_secp256k1_pubkey(&signer.public_key)?;
    Ok(address::account_address(&pk))
}

fn parse(bytes: &[u8], cfg: &CosmosSimConfig) -> OicResult<Parsed> {
    let raw = TxRaw::decode(bytes)?;
    let body = TxBody::decode(&raw.body_bytes)?;
    let auth = AuthInfo::decode(&raw.auth_info_bytes)?;
    let [msg] = body.messages.as_slice() else {
        return Err(OicError::unsupported("the simulator executes exactly one message per transaction"));
    };
    if msg.type_url != MSG_SEND_TYPE_URL {
        return Err(OicError::unsupported(format!("the simulator does not execute `{}`", msg.type_url)));
    }
    let send = MsgSend::decode(&msg.value)?;
    let [signer] = auth.signer_infos.as_slice() else {
        return Err(OicError::unsupported("exactly one signer is supported"));
    };
    if signer.mode != SIGN_MODE_DIRECT {
        return Err(OicError::unsupported("only SIGN_MODE_DIRECT is supported"));
    }
    let pubkey: [u8; 33] = decode_secp256k1_pubkey(&signer.public_key)?.try_into().map_err(|_| OicError::invalid_request("signer key must be 33 bytes"))?;
    let from_addr = address::account_address(&pubkey);
    if address::decode(&cfg.bech32_prefix, &send.from_address)? != from_addr {
        return Err(OicError::invalid_signature("MsgSend.from_address is not the signer"));
    }
    let to: [u8; 20] = address::decode(&cfg.bech32_prefix, &send.to_address)?.try_into().map_err(|_| OicError::invalid_request("recipient must be a 20-byte account"))?;
    let coin = |c: &[Coin], what: &str| -> OicResult<u128> {
        match c {
            [c] if c.denom == cfg.denom => c.amount_u128(),
            _ => Err(OicError::invalid_request(format!("{what} must be one coin of {}", cfg.denom))),
        }
    };
    if !auth.fee.payer.is_empty() || !auth.fee.granter.is_empty() {
        return Err(OicError::unsupported("fee payers and fee grants are not simulated"));
    }
    let [signature] = raw.signatures.as_slice() else {
        return Err(OicError::invalid_signature("exactly one signature is required"));
    };
    Ok(Parsed {
        hash: Sha256::digest(bytes).into(),
        from: from_addr,
        to,
        amount: coin(&send.amount, "MsgSend.amount")?,
        fee: coin(&auth.fee.amount, "fee")?,
        gas_limit: auth.fee.gas_limit,
        sequence: signer.sequence,
        timeout_height: body.timeout_height,
        pubkey,
        body_bytes: raw.body_bytes.clone(),
        auth_info_bytes: raw.auth_info_bytes.clone(),
        signature: signature.clone(),
    })
}

/// Which view of the chain an evidence bundle is anchored at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CosmosCommitment {
    Latest,
    Finalized,
}

/// What to put in an evidence bundle beyond the always-present items
/// (`chain_id`, `gas_limit`, `fee_amount`).
#[derive(Clone, Debug)]
pub struct CosmosEvidenceQuery {
    commitment: CosmosCommitment,
    accounts: Vec<[u8; 20]>,
    txs: Vec<[u8; 32]>,
    signed: Vec<(String, u32, Vec<u8>)>,
}

impl CosmosEvidenceQuery {
    /// Anchored at the head block.
    pub fn latest() -> Self {
        CosmosEvidenceQuery { commitment: CosmosCommitment::Latest, accounts: vec![], txs: vec![], signed: vec![] }
    }
    /// Anchored at the finalized block.
    pub fn finalized() -> Self {
        CosmosEvidenceQuery { commitment: CosmosCommitment::Finalized, ..Self::latest() }
    }
    /// Add `account:<bech32>` (omitted while the account does not exist).
    pub fn account(mut self, a: [u8; 20]) -> Self {
        self.accounts.push(a);
        self
    }
    /// Add `tx:<HASH>`: `Committed` when included at or below the view, else `NotFound`.
    pub fn tx(mut self, h: [u8; 32]) -> Self {
        self.txs.push(h);
        self
    }
    /// [`Self::tx`] from a [`ChainTxId`]; `InvalidRequest` when it is not this chain's format.
    pub fn tx_id(self, id: &ChainTxId) -> OicResult<Self> {
        Ok(self.tx(parse_tx_id(id)?))
    }
    /// Add `signed_tx:<candidate>:<rev>` (must decode as `TxRaw`).
    pub fn signed(mut self, candidate_id: impl Into<String>, revision: u32, bytes: Vec<u8>) -> Self {
        self.signed.push((candidate_id.into(), revision, bytes));
        self
    }
}

#[derive(Clone, Default)]
struct State {
    accounts: BTreeMap<[u8; 20], CosmosAccount>,
    next_number: u64,
}

impl State {
    fn credit(&mut self, a: &[u8; 20], amount: u128) -> OicResult<()> {
        let n = self.next_number;
        let acct = self.accounts.entry(*a).or_insert_with(|| CosmosAccount { account_number: n, sequence: 0, balance: 0 });
        if acct.account_number == n {
            self.next_number += 1;
        }
        acct.balance = acct.balance.checked_add(amount).ok_or_else(|| crate::overflow("balance"))?;
        Ok(())
    }
}

#[derive(Clone)]
struct Pending {
    parsed: Parsed,
}

impl Clone for Parsed {
    fn clone(&self) -> Self {
        Parsed { body_bytes: self.body_bytes.clone(), auth_info_bytes: self.auth_info_bytes.clone(), signature: self.signature.clone(), ..*self }
    }
}

struct Inner {
    cfg: CosmosSimConfig,
    state: State,
    snapshots: Vec<State>,
    blocks: Vec<CosmosBlock>,
    queue: Vec<Pending>,
    index: BTreeMap<[u8; 32], (u64, usize)>,
    dropped: BTreeMap<[u8; 32], String>,
    lies: BTreeMap<String, BTreeMap<[u8; 32], TxLookup>>,
}

impl Inner {
    fn head(&self) -> &CosmosBlock {
        self.blocks.last().expect("genesis")
    }

    fn finalized_height(&self) -> u64 {
        self.head().height.saturating_sub(self.cfg.finality_lag)
    }

    fn check_tx(&mut self, bytes: &[u8]) -> OicResult<[u8; 32]> {
        let p = parse(bytes, &self.cfg)?;
        if self.index.contains_key(&p.hash) || self.queue.iter().any(|q| q.parsed.hash == p.hash) {
            return Err(OicError::resource_conflict("transaction already in the mempool or a block"));
        }
        let acct = self.state.accounts.get(&p.from).ok_or_else(|| OicError::invalid_request("sender account does not exist"))?.clone();
        let doc = SignDoc { body_bytes: p.body_bytes.clone(), auth_info_bytes: p.auth_info_bytes.clone(), chain_id: self.cfg.chain_id.clone(), account_number: acct.account_number };
        oic_adapter_cosmos::verify_signature(&p.pubkey, &doc.encode(), &p.signature)?;
        let queued: Vec<&Parsed> = self.queue.iter().map(|q| &q.parsed).filter(|q| q.from == p.from).collect();
        let expected = acct.sequence + queued.len() as u64;
        if p.sequence != expected {
            return Err(OicError::resource_conflict(format!("account sequence mismatch: expected {expected}, got {}", p.sequence)));
        }
        let min_fee = (p.gas_limit as u128 * self.cfg.min_gas_price_milli).div_ceil(1000);
        if p.fee < min_fee {
            return Err(OicError::invalid_request(format!("insufficient fee: {} < {min_fee}", p.fee)));
        }
        let committed: u128 = queued.iter().map(|q| q.fee).sum();
        if p.fee + committed > acct.balance {
            return Err(OicError::invalid_request("insufficient funds to pay the fee"));
        }
        if p.timeout_height != 0 && p.timeout_height <= self.head().height {
            return Err(OicError::invalid_request("timeout height already passed"));
        }
        let hash = p.hash;
        self.queue.push(Pending { parsed: p });
        Ok(hash)
    }

    fn produce(&mut self, now: UnixSeconds) -> CosmosBlock {
        let height = self.head().height + 1;
        let mut records = Vec::new();
        for Pending { parsed: p } in std::mem::take(&mut self.queue) {
            if p.timeout_height != 0 && height > p.timeout_height {
                self.dropped.insert(p.hash, "timeout height passed".into());
                continue;
            }
            let Some(acct) = self.state.accounts.get_mut(&p.from) else {
                self.dropped.insert(p.hash, "sender account vanished".into());
                continue;
            };
            if acct.sequence != p.sequence || acct.balance < p.fee {
                self.dropped.insert(p.hash, "sequence or fee no longer valid".into());
                continue;
            }
            acct.balance -= p.fee;
            acct.sequence += 1;
            let (code, gas_used, moved) = if p.gas_limit < GAS_PER_SEND {
                (CODE_OUT_OF_GAS, p.gas_limit, 0)
            } else if acct.balance < p.amount {
                (CODE_INSUFFICIENT_FUNDS, GAS_PER_SEND, 0)
            } else {
                acct.balance -= p.amount;
                (0, GAS_PER_SEND, p.amount)
            };
            if moved > 0 && self.state.credit(&p.to, moved).is_err() {
                // Unreachable with u128 supplies; undo rather than mint.
                if let Some(a) = self.state.accounts.get_mut(&p.from) {
                    a.balance += moved;
                }
            }
            self.index.insert(p.hash, (height, records.len()));
            records.push(CosmosTxRecord { hash: p.hash, from: p.from, to: p.to, amount: moved, fee: p.fee, code, gas_used });
        }
        let parent = self.head().hash;
        let ids: Vec<&[u8]> = records.iter().map(|r| r.hash.as_slice()).collect();
        let block = CosmosBlock { height, hash: crate::block_hash(&parent, height, &ids, 0), parent_hash: parent, timestamp: now, transactions: records };
        self.blocks.push(block.clone());
        self.snapshots.push(self.state.clone());
        block
    }

    fn lookup(&self, view: u64, h: &[u8; 32]) -> TxLookup {
        match self.index.get(h) {
            Some(&(height, i)) if height <= view => {
                let b = &self.blocks[height as usize];
                let r = &b.transactions[i];
                TxLookup::Committed(TxObservation { height, block_hash: Bytes(b.hash.to_vec()), code: r.code, gas_used: r.gas_used, fee_paid: Amount(r.fee) })
            }
            _ => TxLookup::NotFound,
        }
    }

    fn bundle(&self, source: &EvidenceSourceId, q: &CosmosEvidenceQuery, now: UnixSeconds) -> OicResult<EvidenceBundle> {
        let (view, label) = match q.commitment {
            CosmosCommitment::Latest => (self.head().height, COMMITMENT_LATEST),
            CosmosCommitment::Finalized => (self.finalized_height(), COMMITMENT_FINALIZED),
        };
        let block = &self.blocks[view as usize];
        let snap = &self.snapshots[view as usize];
        let canon = |v: &dyn erased::Canon| v.bytes();
        let mut items = BTreeMap::new();
        items.insert(KEY_CHAIN_ID.to_string(), Bytes(self.cfg.chain_id.as_bytes().to_vec()));
        items.insert(KEY_GAS_LIMIT.to_string(), Bytes(self.cfg.gas_limit.to_be_bytes().to_vec()));
        items.insert(KEY_FEE_AMOUNT.to_string(), Bytes(self.cfg.fee_amount.to_be_bytes().to_vec()));
        for a in &q.accounts {
            if let Some(acct) = snap.accounts.get(a) {
                let ev = AccountEvidence { account_number: acct.account_number, sequence: acct.sequence, balance: Amount(acct.balance) };
                items.insert(account_key(&address::encode(&self.cfg.bech32_prefix, a)), canon(&ev)?);
            }
        }
        let lies = self.lies.get(source.as_str());
        for h in &q.txs {
            let l = lies.and_then(|l| l.get(h)).cloned().unwrap_or_else(|| self.lookup(view, h));
            items.insert(tx_key(h), canon(&l)?);
        }
        for (c, rev, bytes) in &q.signed {
            TxRaw::decode(bytes)?;
            items.insert(signed_tx_key(c, *rev), Bytes(bytes.clone()));
        }
        Ok(EvidenceBundle { attestations: Vec::new(),
            chain_profile_id: ChainProfileId::unchecked(CHAIN_PROFILE_ID),
            network_id: NetworkId::unchecked(NETWORK_ID),
            state: StateReference { height: view, hash: Bytes(block.hash.to_vec()), commitment: label.to_string() },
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

/// Simulated Cosmos SDK chain. `Send + Sync`; share it with `Arc`.
pub struct CosmosSimulator {
    inner: Mutex<Inner>,
    clock: SimClock,
    faucet: SigningKey,
}

impl CosmosSimulator {
    /// Height 0 is genesis; the faucet account (number 0) holds [`FAUCET_GENESIS_BALANCE`].
    /// `InvalidRequest` when `gas_limit`, `max_timeout_blocks` or the denom is empty/zero.
    pub fn new(cfg: CosmosSimConfig, clock: SimClock) -> OicResult<Self> {
        if cfg.gas_limit == 0 || cfg.max_timeout_blocks == 0 || cfg.denom.is_empty() || cfg.chain_id.is_empty() {
            return Err(OicError::invalid_request("gas_limit, max_timeout_blocks, denom and chain_id must be set"));
        }
        let faucet = SigningKey::from_bytes((&sha256_parts(&[b"oic-devsim-cosmos-faucet", &cfg.seed])).into()).map_err(|_| OicError::internal("faucet key"))?;
        let mut state = State::default();
        state.credit(&address::account_address(faucet.verifying_key().to_encoded_point(true).as_bytes()), FAUCET_GENESIS_BALANCE)?;
        let genesis_parent = sha256_parts(&[b"oic-devsim-cosmos-genesis", &cfg.seed]);
        let genesis = CosmosBlock { height: 0, hash: crate::block_hash(&genesis_parent, 0, &[], 0), parent_hash: genesis_parent, timestamp: clock.now(), transactions: vec![] };
        let inner = Inner {
            cfg,
            snapshots: vec![state.clone()],
            state,
            blocks: vec![genesis],
            queue: vec![],
            index: BTreeMap::new(),
            dropped: BTreeMap::new(),
            lies: BTreeMap::new(),
        };
        Ok(CosmosSimulator { inner: Mutex::new(inner), clock, faucet })
    }

    /// The configuration the simulator was built with.
    pub fn config(&self) -> CosmosSimConfig {
        lock(&self.inner).cfg.clone()
    }

    /// The shared clock; advance it to move ledger time and evidence `observed_at`.
    pub fn clock(&self) -> &SimClock {
        &self.clock
    }

    /// The enrolled development profile (`finality_depth` 0: the `finalized` view is final).
    pub fn profile(&self) -> ChainProfile {
        let cfg = self.config();
        let binding = CosmosNetworkBinding { chain_id: cfg.chain_id, bech32_prefix: cfg.bech32_prefix, native_denom: cfg.denom, max_timeout_blocks: cfg.max_timeout_blocks };
        ChainProfile { evidence_sources: Vec::new(),
            chain_profile_id: ChainProfileId::unchecked(CHAIN_PROFILE_ID),
            adapter_id: AdapterId::unchecked(ADAPTER_ID),
            network_id: NetworkId::unchecked(NETWORK_ID),
            network_binding: binding.to_profile_bytes().expect("binding encodes"),
            display_name: "OIC Cosmos development simulator — DEVELOPMENT ONLY".to_string(),
            accepted_versions: vec![VERSION_SIGN_MODE_DIRECT.to_string()],
            finality_commitment: COMMITMENT_FINALIZED.to_string(),
            finality_depth: 0,
            max_evidence_age_seconds: PROFILE_MAX_EVIDENCE_AGE_SECONDS,
            accepted_trust_levels: vec![EvidenceTrustLevel::DevelopmentSimulator],
        }
    }

    /// Bech32 form of a 20-byte account under the configured prefix.
    pub fn bech32(&self, a: &[u8; 20]) -> String {
        address::encode(&lock(&self.inner).cfg.bech32_prefix, a)
    }

    /// Address of the faucet account that [`CosmosSimulator::fund`] spends from.
    pub fn faucet_address(&self) -> [u8; 20] {
        address::account_address(self.faucet.verifying_key().to_encoded_point(true).as_bytes())
    }

    /// Send `amount` from the faucet with a real signed `MsgSend` through
    /// CheckTx; [`Self::produce_block`] includes it.
    pub fn fund(&self, to: &[u8; 20], amount: u128) -> OicResult<ChainTxId> {
        let mut g = lock(&self.inner);
        let pk: [u8; 33] = self.faucet.verifying_key().to_encoded_point(true).as_bytes().try_into().expect("33 bytes");
        let from = address::account_address(&pk);
        let acct = g.state.accounts[&from].clone();
        let pending = g.queue.iter().filter(|q| q.parsed.from == from).count() as u64;
        let cfg = &g.cfg;
        let coin = |a: u128| Coin { denom: cfg.denom.clone(), amount: a.to_string() };
        let send = MsgSend { from_address: address::encode(&cfg.bech32_prefix, &from), to_address: address::encode(&cfg.bech32_prefix, to), amount: vec![coin(amount)] };
        let body = TxBody { messages: vec![Any { type_url: MSG_SEND_TYPE_URL.into(), value: send.encode() }], memo: String::new(), timeout_height: 0 };
        let gas_limit = GAS_PER_SEND * 2;
        let auth = AuthInfo {
            signer_infos: vec![SignerInfo { public_key: encode_secp256k1_pubkey(&pk), mode: SIGN_MODE_DIRECT, sequence: acct.sequence + pending }],
            fee: Fee { amount: vec![coin((gas_limit as u128 * cfg.min_gas_price_milli).div_ceil(1000))], gas_limit, payer: String::new(), granter: String::new() },
        };
        let doc = SignDoc { body_bytes: body.encode(), auth_info_bytes: auth.encode(), chain_id: cfg.chain_id.clone(), account_number: acct.account_number };
        let raw = TxRaw { body_bytes: doc.body_bytes.clone(), auth_info_bytes: doc.auth_info_bytes.clone(), signatures: vec![sign(&self.faucet, &doc.encode())] }.encode();
        g.check_tx(&raw).map(|h| tx_id(&h))
    }

    /// CheckTx and enqueue signed `TxRaw` bytes. `Ok` is a mempool acknowledgement, not inclusion.
    pub fn submit(&self, signed_bytes: &[u8]) -> OicResult<ChainTxId> {
        lock(&self.inner).check_tx(signed_bytes).map(|h| tx_id(&h))
    }

    /// Commit the next block with every queued transaction (DeliverTx).
    pub fn produce_block(&self) -> OicResult<CosmosBlock> {
        let now = self.clock.now();
        Ok(lock(&self.inner).produce(now))
    }

    /// [`Self::produce_block`] `n` times; returns the blocks in order.
    pub fn produce_blocks(&self, n: u64) -> OicResult<Vec<CosmosBlock>> {
        (0..n).map(|_| self.produce_block()).collect()
    }

    /// The head block as a `latest` [`StateReference`] (the anchor of `latest()` evidence).
    pub fn head(&self) -> StateReference {
        let g = lock(&self.inner);
        let b = g.head();
        StateReference { height: b.height, hash: Bytes(b.hash.to_vec()), commitment: COMMITMENT_LATEST.to_string() }
    }

    /// The finalized block as a `finalized` [`StateReference`] (`finality_lag` behind the head).
    pub fn finalized(&self) -> StateReference {
        let g = lock(&self.inner);
        let b = &g.blocks[g.finalized_height() as usize];
        StateReference { height: b.height, hash: Bytes(b.hash.to_vec()), commitment: COMMITMENT_FINALIZED.to_string() }
    }

    /// Block at `height`, or `None` above the head.
    pub fn block(&self, height: u64) -> Option<CosmosBlock> {
        lock(&self.inner).blocks.get(usize::try_from(height).ok()?).cloned()
    }

    /// Current account state, or `None` before the account is first credited.
    pub fn account(&self, a: &[u8; 20]) -> Option<CosmosAccount> {
        lock(&self.inner).state.accounts.get(a).cloned()
    }

    /// Current native balance (0 for an absent account).
    pub fn balance(&self, a: &[u8; 20]) -> u128 {
        self.account(a).map_or(0, |a| a.balance)
    }

    /// Native balance at an exact canonical block. `StaleEvidence` for a
    /// missing or non-canonical block, `UnsupportedCapability` for any asset
    /// other than the native denom.
    pub fn balance_at(&self, state: &StateReference, a: &[u8; 20], asset: &AssetKind) -> OicResult<Amount> {
        if *asset != AssetKind::Native {
            return Err(OicError::unsupported("Cosmos simulator holds only the native denom"));
        }
        let g = lock(&self.inner);
        let h = usize::try_from(state.height).map_err(|_| OicError::stale_evidence("height out of range"))?;
        let b = g.blocks.get(h).ok_or_else(|| OicError::stale_evidence("block missing"))?;
        if b.hash.as_slice() != state.hash.as_slice() {
            return Err(OicError::stale_evidence("block is not canonical"));
        }
        Ok(Amount(g.snapshots[h].accounts.get(a).map_or(0, |x| x.balance)))
    }

    /// Committed result of a transaction, `None` while queued, dropped or unknown.
    pub fn tx_result(&self, id: &ChainTxId) -> OicResult<Option<CosmosTxRecord>> {
        let h = parse_tx_id(id)?;
        let g = lock(&self.inner);
        Ok(g.index.get(&h).map(|&(b, i)| g.blocks[b as usize].transactions[i].clone()))
    }

    /// Why a transaction left the mempool without being committed.
    pub fn dropped_reason(&self, id: &ChainTxId) -> OicResult<Option<String>> {
        let h = parse_tx_id(id)?;
        Ok(lock(&self.inner).dropped.get(&h).cloned())
    }

    /// Evidence from the honest source [`SOURCE_ID`].
    pub fn evidence(&self, q: &CosmosEvidenceQuery) -> OicResult<EvidenceBundle> {
        self.evidence_from(&EvidenceSourceId::unchecked(SOURCE_ID), q)
    }

    /// Evidence as reported by `source`, honest except for [`Self::set_lie`] overrides.
    pub fn evidence_from(&self, source: &EvidenceSourceId, q: &CosmosEvidenceQuery) -> OicResult<EvidenceBundle> {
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

/// Low-s 64-byte `r || s` over `SHA256(message)`: what a Cosmos secp256k1 key returns.
pub fn sign(sk: &SigningKey, message: &[u8]) -> Vec<u8> {
    let sig: Signature = sk.sign_prehash(&Sha256::digest(message)).expect("32-byte prehash");
    sig.normalize_s().unwrap_or(sig).to_bytes().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tx_id_round_trip() {
        let h = [0xab; 32];
        assert_eq!(parse_tx_id(&tx_id(&h)).unwrap(), h);
        assert!(parse_tx_id(&ChainTxId::unchecked(hex::encode(h))).is_err());
    }
}
