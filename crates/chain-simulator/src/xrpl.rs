//! Simulated XRP Ledger — DEVELOPMENT ONLY.
//!
//! Model:
//!
//! * Account roots `{balance, sequence, owner_count, flags}`. A seeded
//!   faucet account (Ed25519 master key) holds [`FAUCET_GENESIS_DROPS`] at
//!   genesis (ledger 1).
//! * Transactions are native-XRP `Payment`s parsed with the pinned adapter
//!   codec ([`oic_adapter_xrpl::codec::Payment`]). `SigningPubKey` must be an
//!   Ed25519 master key whose AccountID is `Account`, and `TxnSignature`
//!   must verify (strict Ed25519) over `"STX\0" || unsigned bytes`. Regular
//!   keys, multisigning and other transaction types are not modelled.
//! * Submission is provisional acceptance into the open ledger, never a
//!   validated result (I10). Admission refuses: a known hash
//!   (`ResourceConflict`); a wrong `NetworkID` field; a fee below the base
//!   fee (`BudgetExceeded`); a `LastLedgerSequence` at or below the last
//!   closed ledger (`StaleEvidence`); a sequence already used
//!   (`ResourceConflict`). A pending payment with the same account and
//!   sequence is replaced only by one paying at least 25% more fee.
//! * [`XrplSimulator::close_ledger`] applies pending payments in
//!   (account, sequence) order. A payment whose sequence is not yet the
//!   account's next stays queued; one whose `LastLedgerSequence` is below the
//!   new ledger is dropped (never included). An included payment charges its
//!   fee and consumes its sequence; it moves the amount with `tesSUCCESS`, or
//!   only charges the fee with `tecUNFUNDED_PAYMENT` (balance above reserve
//!   too small) or `tecNO_DST_INSUF_XRP` (new account below the base reserve).
//! * A ledger is validated once [`XrplSimulator`]'s `validation_lag` more
//!   ledgers have closed after it; validated ledgers are final (no reorgs).
//!
//! Evidence: [`XrplSimulator::evidence`] produces the items
//! `oic_adapter_xrpl::evidence` documents. A [`XrplCommitment::Validated`]
//! bundle is anchored at the latest validated ledger with `commitment =
//! "validated"` (the profile's finality commitment); a
//! [`XrplCommitment::Current`] bundle is anchored at the last closed ledger.
//! Account items always come from the validated ledger, as the adapter
//! requires. `crates/chain-simulator/tests/xrpl.rs` shows the whole flow.

use crate::clock::SimClock;
use crate::{lock, sha256_parts, EVIDENCE_MAX_STALENESS_SECONDS, PROFILE_MAX_EVIDENCE_AGE_SECONDS, VERIFIER_VERSION};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use oic_adapter_api::ChainProfile;
use oic_adapter_xrpl::address::{account_id, ed25519_signing_pub_key};
use oic_adapter_xrpl::codec::{tx_hash, tx_hash_display, tx_hash_from_display, Payment};
use oic_adapter_xrpl::evidence::{account_key, tx_key, AccountEvidence, LedgerEvidence, TxObservation, KEY_LEDGER, KEY_NETWORK_ID};
use oic_adapter_xrpl::{network_binding_for, ADAPTER_ID, NETWORK_ID_FIELD_THRESHOLD, VERSION_PAYMENT};
use oic_domain_types::*;
use std::collections::BTreeMap;
use std::sync::Mutex;

/// `chain_profile_id` of [`XrplSimulator::profile`] and of every bundle.
pub const CHAIN_PROFILE_ID: &str = "xrpl-devsim-v1";
/// `network_id` of [`XrplSimulator::profile`] and of every bundle.
pub const NETWORK_ID: &str = "xrpl-devsim";
/// Evidence source id of the honest simulator view.
pub const SOURCE_ID: &str = "devsim-xrpl";
/// XRPL NetworkID of the simulator (devnet's id; no `NetworkID` field).
pub const DEFAULT_XRPL_NETWORK_ID: u32 = 2;
/// `commitment` of validated-ledger bundles; the profile's finality commitment.
pub const FINALITY_COMMITMENT: &str = "validated";
/// `commitment` of bundles anchored at the last closed, unvalidated ledger.
pub const CURRENT_COMMITMENT: &str = "current";
/// Transaction cost in drops; submissions paying less are refused.
pub const DEFAULT_BASE_FEE: u64 = 10;
/// Account reserve in drops; also the minimum payment that creates an account.
pub const DEFAULT_RESERVE_BASE: u64 = 1_000_000;
/// Reserve per owned ledger object, in drops.
pub const DEFAULT_RESERVE_INCREMENT: u64 = 200_000;
/// Ledgers that must close after a ledger before it is validated.
pub const DEFAULT_VALIDATION_LAG: u32 = 1;
/// Faucet balance at genesis, in drops.
pub const FAUCET_GENESIS_DROPS: u64 = 1_000_000_000 * 1_000_000;
/// A same-sequence replacement must pay at least this percentage more fee.
pub const REPLACEMENT_FEE_BUMP_PERCENT: u64 = 25;

/// `ChainTxId` (upper-case hex hash) of a transaction hash.
pub fn tx_id(hash: &[u8; 32]) -> ChainTxId {
    ChainTxId::unchecked(tx_hash_display(hash))
}

/// AccountID of an Ed25519 signing key's master key.
pub fn account_of(sk: &SigningKey) -> [u8; 20] {
    account_id(&ed25519_signing_pub_key(&sk.verifying_key().to_bytes()))
}

/// Sign `p` with `sk` (sets `signing_pub_key` and `txn_signature`) and
/// return the signed blob.
pub fn sign_payment(sk: &SigningKey, p: &mut Payment) -> Vec<u8> {
    p.signing_pub_key = ed25519_signing_pub_key(&sk.verifying_key().to_bytes());
    p.txn_signature = None;
    p.txn_signature = Some(sk.sign(&p.signing_message()).to_bytes().to_vec());
    p.encode_signed()
}

/// Settings for [`XrplSimulator::new`]. Start from `XrplSimConfig::default()`
/// or [`XrplSimConfig::with_seed`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XrplSimConfig {
    /// Seeds the faucet key and the genesis hash.
    pub seed: [u8; 32],
    /// XRPL `NetworkID`; the profile's network binding.
    pub network_id: u32,
    /// Minimum transaction cost, in drops.
    pub base_fee: u64,
    /// Base account reserve, in drops.
    pub reserve_base: u64,
    /// Reserve per owned object, in drops.
    pub reserve_increment: u64,
    /// Ledgers that must close after a ledger before it is validated.
    pub validation_lag: u32,
}

impl Default for XrplSimConfig {
    fn default() -> Self {
        XrplSimConfig {
            seed: [0; 32],
            network_id: DEFAULT_XRPL_NETWORK_ID,
            base_fee: DEFAULT_BASE_FEE,
            reserve_base: DEFAULT_RESERVE_BASE,
            reserve_increment: DEFAULT_RESERVE_INCREMENT,
            validation_lag: DEFAULT_VALIDATION_LAG,
        }
    }
}

impl XrplSimConfig {
    /// Default parameters with `seed`, which fixes the faucet key and genesis hash.
    pub fn with_seed(seed: [u8; 32]) -> Self {
        XrplSimConfig { seed, ..Default::default() }
    }
}

/// An account root (also the simulator's query result).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct XrplAccount {
    /// Balance, in drops.
    pub balance: u64,
    /// Next sequence number.
    pub sequence: u32,
    /// Owned ledger objects.
    pub owner_count: u32,
    /// AccountRoot flags (`lsf*`).
    pub flags: u32,
}

/// A payment as applied in an [`XrplLedger`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XrplIncludedTx {
    /// Transaction hash.
    pub hash: [u8; 32],
    /// The signed payment.
    pub payment: Payment,
    /// Engine result, such as `tesSUCCESS` or a `tec*` code.
    pub result: String,
    /// Drops delivered (0 unless `tesSUCCESS`).
    pub delivered: u64,
}

/// A closed ledger; read it with [`XrplSimulator::ledger`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XrplLedger {
    /// Ledger index.
    pub index: u32,
    /// Ledger hash.
    pub hash: [u8; 32],
    /// Parent ledger hash.
    pub parent_hash: [u8; 32],
    /// Clock time when it closed.
    pub close_time: UnixSeconds,
    /// Applied transactions, in order.
    pub transactions: Vec<XrplIncludedTx>,
}

/// Which ledger an [`XrplEvidenceQuery`] reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum XrplCommitment {
    /// Last closed (not yet validated) ledger.
    Current,
    /// Latest validated ledger.
    #[default]
    Validated,
}

/// What a bundle contains beyond `network_id` and `ledger`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct XrplEvidenceQuery {
    /// Ledger to read.
    pub commitment: XrplCommitment,
    /// `account:<address>` from the validated ledger.
    pub accounts: Vec<[u8; 20]>,
    /// `tx:<HASH>`.
    pub hashes: Vec<[u8; 32]>,
}

impl XrplEvidenceQuery {
    /// A query anchored at the latest validated ledger; add items with the builder methods below.
    pub fn validated() -> Self {
        Self::default()
    }
    /// A query anchored at the last closed ledger (provisional results).
    pub fn current() -> Self {
        XrplEvidenceQuery { commitment: XrplCommitment::Current, ..Default::default() }
    }
    /// Include `account:<address>` (from the validated ledger) for `a`.
    pub fn account(mut self, a: [u8; 20]) -> Self {
        self.accounts.push(a);
        self
    }
    /// Include `tx:<HASH>`.
    pub fn tx(mut self, hash: [u8; 32]) -> Self {
        self.hashes.push(hash);
        self
    }
    /// Include `tx:<HASH>` for a `ChainTxId`; refuses malformed ids.
    pub fn tx_id(self, id: &ChainTxId) -> OicResult<Self> {
        Ok(self.tx(tx_hash_from_display(id.as_str())?))
    }
}

type State = BTreeMap<[u8; 20], XrplAccount>;

#[derive(Clone, Debug)]
struct Pending {
    hash: [u8; 32],
    payment: Payment,
}

struct Inner {
    cfg: XrplSimConfig,
    ledgers: Vec<XrplLedger>,
    /// State after each ledger (index `i` is ledger `i + 1`).
    snapshots: Vec<State>,
    pending: Vec<Pending>,
    lies: BTreeMap<String, BTreeMap<[u8; 32], TxObservation>>,
}

impl Inner {
    fn closed(&self) -> &XrplLedger {
        self.ledgers.last().expect("genesis")
    }

    fn state(&self) -> &State {
        self.snapshots.last().expect("genesis")
    }

    fn validated_index(&self) -> u32 {
        self.closed().index.saturating_sub(self.cfg.validation_lag).max(1)
    }

    fn ledger(&self, index: u32) -> &XrplLedger {
        &self.ledgers[(index - 1) as usize]
    }

    fn reserve(&self, a: &XrplAccount) -> u64 {
        self.cfg.reserve_base + a.owner_count as u64 * self.cfg.reserve_increment
    }

    fn submit(&mut self, bytes: &[u8]) -> OicResult<ChainTxId> {
        let p = Payment::decode(bytes)?;
        let sig = p.txn_signature.clone().ok_or_else(|| OicError::invalid_signature("transaction has no TxnSignature"))?;
        let hash = tx_hash(bytes);
        if self.pending.iter().any(|q| q.hash == hash) || self.ledgers.iter().any(|l| l.transactions.iter().any(|t| t.hash == hash)) {
            return Err(OicError::resource_conflict(format!("transaction {} is already known", tx_hash_display(&hash))));
        }
        let expected = (self.cfg.network_id > NETWORK_ID_FIELD_THRESHOLD).then_some(self.cfg.network_id);
        if p.network_id != expected {
            return Err(OicError::scope(format!("NetworkID field {:?} is wrong for network {}", p.network_id, self.cfg.network_id)));
        }
        let key: [u8; 32] = match p.signing_pub_key.as_slice() {
            [0xED, rest @ ..] if rest.len() == 32 => rest.try_into().expect("32"),
            _ => return Err(OicError::unsupported("only Ed25519 master-key signing is modelled")),
        };
        if account_id(&p.signing_pub_key) != p.account {
            return Err(OicError::invalid_signature("SigningPubKey is not the account's master key (regular keys are not modelled)"));
        }
        let vk = VerifyingKey::from_bytes(&key).map_err(|_| OicError::invalid_signature("SigningPubKey is not an Ed25519 point"))?;
        let sig: [u8; 64] = sig.try_into().map_err(|_| OicError::invalid_signature("TxnSignature must be 64 bytes"))?;
        vk.verify_strict(&p.signing_message(), &Signature::from_bytes(&sig)).map_err(|_| OicError::invalid_signature("TxnSignature does not verify"))?;
        if p.fee_drops < self.cfg.base_fee {
            return Err(OicError::budget(format!("fee {} is below the base fee {}", p.fee_drops, self.cfg.base_fee)));
        }
        if p.last_ledger_sequence <= self.closed().index {
            return Err(OicError::stale_evidence("LastLedgerSequence has already passed"));
        }
        let acct = self.state().get(&p.account).cloned().ok_or_else(|| OicError::budget("the sending account does not exist"))?;
        if p.sequence < acct.sequence {
            return Err(OicError::resource_conflict(format!("sequence {} is already used (account sequence {})", p.sequence, acct.sequence)));
        }
        if let Some(k) = self.pending.iter().position(|q| q.payment.account == p.account && q.payment.sequence == p.sequence) {
            let old = self.pending[k].payment.fee_drops;
            if (p.fee_drops as u128) * 100 < (old as u128) * (100 + REPLACEMENT_FEE_BUMP_PERCENT as u128) {
                return Err(OicError::resource_conflict(format!("a pending transaction already uses sequence {}; a replacement must pay {REPLACEMENT_FEE_BUMP_PERCENT}% more fee", p.sequence)));
            }
            self.pending.remove(k);
        }
        self.pending.push(Pending { hash, payment: p });
        Ok(tx_id(&hash))
    }

    fn close(&mut self, close_time: UnixSeconds) -> XrplLedger {
        let parent = self.closed().clone();
        let index = parent.index + 1;
        let mut state = self.state().clone();
        let mut queue = std::mem::take(&mut self.pending);
        queue.retain(|q| q.payment.last_ledger_sequence >= index);
        queue.sort_by_key(|q| (q.payment.account, q.payment.sequence));
        let mut transactions = Vec::new();
        let mut kept = Vec::new();
        for q in queue {
            let p = &q.payment;
            let Some(mut from) = state.get(&p.account).cloned() else {
                kept.push(q);
                continue;
            };
            if p.sequence != from.sequence || from.balance < p.fee_drops {
                kept.push(q);
                continue;
            }
            from.balance -= p.fee_drops;
            from.sequence += 1;
            let spendable = from.balance.saturating_sub(self.reserve(&from));
            let dest = state.get(&p.destination).cloned();
            let result = if p.amount_drops > spendable {
                "tecUNFUNDED_PAYMENT"
            } else if dest.is_none() && p.amount_drops < self.cfg.reserve_base {
                "tecNO_DST_INSUF_XRP"
            } else {
                "tesSUCCESS"
            };
            let delivered = if result == "tesSUCCESS" { p.amount_drops } else { 0 };
            from.balance -= delivered;
            state.insert(p.account, from);
            if delivered > 0 {
                let mut to = dest.unwrap_or(XrplAccount { sequence: index, ..Default::default() });
                to.balance += delivered;
                state.insert(p.destination, to);
            }
            transactions.push(XrplIncludedTx { hash: q.hash, payment: q.payment.clone(), result: result.into(), delivered });
        }
        self.pending = kept;
        let ids: Vec<&[u8]> = transactions.iter().map(|t| t.hash.as_slice()).collect();
        let hash = crate::block_hash(&parent.hash, index as u64, &ids, 0);
        let ledger = XrplLedger { index, hash, parent_hash: parent.hash, close_time, transactions };
        self.ledgers.push(ledger.clone());
        self.snapshots.push(state);
        ledger
    }

    fn observation(&self, view: u32, hash: &[u8; 32]) -> TxObservation {
        let validated = self.validated_index();
        for l in &self.ledgers[..view as usize] {
            if let Some(t) = l.transactions.iter().find(|t| &t.hash == hash) {
                return TxObservation {
                    found: true,
                    validated: l.index <= validated,
                    ledger_index: l.index,
                    ledger_hash: Bytes(l.hash.to_vec()),
                    result: t.result.clone(),
                    fee_drops: t.payment.fee_drops,
                    delivered_drops: t.delivered,
                };
            }
        }
        TxObservation { found: false, validated: false, ledger_index: 0, ledger_hash: Bytes(vec![]), result: String::new(), fee_drops: 0, delivered_drops: 0 }
    }

    fn bundle(&self, source: &EvidenceSourceId, q: &XrplEvidenceQuery, now: UnixSeconds) -> OicResult<EvidenceBundle> {
        let validated = self.validated_index();
        let view = match q.commitment {
            XrplCommitment::Current => self.closed().index,
            XrplCommitment::Validated => validated,
        };
        let mut items = BTreeMap::new();
        items.insert(KEY_NETWORK_ID.to_string(), Bytes(self.cfg.network_id.to_be_bytes().to_vec()));
        let ledger = LedgerEvidence {
            validated_ledger_index: validated,
            base_fee_drops: self.cfg.base_fee,
            reserve_base_drops: self.cfg.reserve_base,
            reserve_increment_drops: self.cfg.reserve_increment,
        };
        items.insert(KEY_LEDGER.to_string(), canon(&ledger)?);
        let vstate = &self.snapshots[(validated - 1) as usize];
        for a in &q.accounts {
            let ev = match vstate.get(a) {
                Some(acct) => AccountEvidence {
                    exists: true,
                    balance_drops: acct.balance,
                    sequence: acct.sequence,
                    owner_count: acct.owner_count,
                    flags: acct.flags,
                    regular_key: None,
                    signer_list: false,
                },
                None => AccountEvidence { exists: false, balance_drops: 0, sequence: 0, owner_count: 0, flags: 0, regular_key: None, signer_list: false },
            };
            items.insert(account_key(a), canon(&ev)?);
        }
        let lies = self.lies.get(source.as_str());
        for h in &q.hashes {
            let obs = match lies.and_then(|l| l.get(h)) {
                Some(lie) => lie.clone(),
                None => self.observation(view, h),
            };
            items.insert(tx_key(h), canon(&obs)?);
        }
        let l = self.ledger(view);
        let commitment = match q.commitment {
            XrplCommitment::Current => CURRENT_COMMITMENT,
            XrplCommitment::Validated => FINALITY_COMMITMENT,
        };
        Ok(EvidenceBundle { attestations: Vec::new(),
            chain_profile_id: ChainProfileId::unchecked(CHAIN_PROFILE_ID),
            network_id: NetworkId::unchecked(NETWORK_ID),
            state: StateReference { height: view as u64, hash: Bytes(l.hash.to_vec()), commitment: commitment.into() },
            sources: vec![source.clone()],
            trust_level: EvidenceTrustLevel::DevelopmentSimulator,
            observed_at: now,
            max_staleness_seconds: EVIDENCE_MAX_STALENESS_SECONDS,
            verifier_version: VERIFIER_VERSION.to_string(),
            items,
        })
    }
}

fn canon<T: serde::Serialize>(v: &T) -> OicResult<Bytes> {
    Ok(Bytes(oic_canonical_encoding::canonical_bytes(v)?))
}

/// The simulator. `Send + Sync`; share it through an `Arc`.
pub struct XrplSimulator {
    inner: Mutex<Inner>,
    clock: SimClock,
    faucet: SigningKey,
}

impl XrplSimulator {
    /// A ledger chain whose genesis ledger (index 1) gives the faucet
    /// [`FAUCET_GENESIS_DROPS`]. Fails when `validation_lag` would make the
    /// validated ledger meaningless (above 100) or the base fee is zero.
    pub fn new(cfg: XrplSimConfig, clock: SimClock) -> OicResult<Self> {
        if cfg.base_fee == 0 || cfg.validation_lag > 100 {
            return Err(OicError::invalid_request("base_fee must be at least 1 and validation_lag at most 100"));
        }
        let faucet = SigningKey::from_bytes(&sha256_parts(&[b"oic-devsim-xrpl-faucet", &cfg.seed]));
        let mut state = State::new();
        state.insert(account_of(&faucet), XrplAccount { balance: FAUCET_GENESIS_DROPS, sequence: 1, owner_count: 0, flags: 0 });
        let hash = sha256_parts(&[b"oic-devsim-xrpl-genesis", &cfg.seed, &cfg.network_id.to_be_bytes()]);
        let genesis = XrplLedger { index: 1, hash, parent_hash: [0; 32], close_time: clock.now(), transactions: vec![] };
        let inner = Inner { cfg, ledgers: vec![genesis], snapshots: vec![state], pending: vec![], lies: BTreeMap::new() };
        Ok(XrplSimulator { inner: Mutex::new(inner), clock, faucet })
    }

    /// The clock that stamps ledgers and `observed_at`.
    pub fn clock(&self) -> &SimClock {
        &self.clock
    }

    /// The parameters the simulator was built with.
    pub fn config(&self) -> XrplSimConfig {
        lock(&self.inner).cfg.clone()
    }

    /// The enrolled development profile: adapter `xrpl`, NetworkID binding,
    /// finality commitment `"validated"`.
    pub fn profile(&self) -> ChainProfile {
        let g = lock(&self.inner);
        ChainProfile { evidence_sources: Vec::new(),
            chain_profile_id: ChainProfileId::unchecked(CHAIN_PROFILE_ID),
            adapter_id: AdapterId::unchecked(ADAPTER_ID),
            network_id: NetworkId::unchecked(NETWORK_ID),
            network_binding: network_binding_for(g.cfg.network_id),
            display_name: "OIC XRPL development simulator — DEVELOPMENT ONLY".into(),
            accepted_versions: vec![VERSION_PAYMENT.to_string()],
            finality_commitment: FINALITY_COMMITMENT.to_string(),
            finality_depth: 1,
            max_evidence_age_seconds: PROFILE_MAX_EVIDENCE_AGE_SECONDS,
            accepted_trust_levels: vec![EvidenceTrustLevel::DevelopmentSimulator],
        }
    }

    /// AccountID of the faucet that [`Self::fund`] pays from.
    pub fn faucet_account(&self) -> [u8; 20] {
        account_of(&self.faucet)
    }

    /// Pay `drops` from the faucet to `to` (submitted, not yet closed).
    pub fn fund(&self, to: [u8; 20], drops: u64) -> OicResult<ChainTxId> {
        let mut g = lock(&self.inner);
        let from = self.faucet_account();
        let seq = g.state()[&from].sequence + g.pending.iter().filter(|q| q.payment.account == from).count() as u32;
        let mut p = Payment {
            network_id: (g.cfg.network_id > NETWORK_ID_FIELD_THRESHOLD).then_some(g.cfg.network_id),
            flags: 0,
            sequence: seq,
            destination_tag: None,
            last_ledger_sequence: g.closed().index + 20,
            amount_drops: drops,
            fee_drops: g.cfg.base_fee,
            signing_pub_key: vec![],
            txn_signature: None,
            account: from,
            destination: to,
        };
        let blob = sign_payment(&self.faucet, &mut p);
        g.submit(&blob)
    }

    /// Test hook: set AccountRoot flags (`lsf*`) of an existing account in
    /// the last closed ledger's state. Evidence shows them once that state
    /// is validated, i.e. after `validation_lag` more ledgers close.
    pub fn set_account_flags(&self, account: [u8; 20], flags: u32) -> OicResult<()> {
        let mut g = lock(&self.inner);
        let state = g.snapshots.last_mut().expect("genesis");
        state.get_mut(&account).ok_or_else(|| OicError::invalid_request("account does not exist"))?.flags = flags;
        Ok(())
    }

    /// Provisionally accept a signed blob (see the module docs).
    pub fn submit(&self, signed_bytes: &[u8]) -> OicResult<ChainTxId> {
        lock(&self.inner).submit(signed_bytes)
    }

    /// Close one ledger, applying the queue.
    pub fn close_ledger(&self) -> OicResult<XrplLedger> {
        let now = self.clock.now();
        Ok(lock(&self.inner).close(now))
    }

    /// Close `n` ledgers in order (see [`Self::close_ledger`]).
    pub fn close_ledgers(&self, n: u32) -> OicResult<Vec<XrplLedger>> {
        (0..n).map(|_| self.close_ledger()).collect()
    }

    /// Last closed ledger.
    pub fn head(&self) -> StateReference {
        let g = lock(&self.inner);
        let l = g.closed();
        StateReference { height: l.index as u64, hash: Bytes(l.hash.to_vec()), commitment: CURRENT_COMMITMENT.into() }
    }

    /// Latest validated ledger.
    pub fn finalized(&self) -> StateReference {
        let g = lock(&self.inner);
        let l = g.ledger(g.validated_index());
        StateReference { height: l.index as u64, hash: Bytes(l.hash.to_vec()), commitment: FINALITY_COMMITMENT.into() }
    }

    /// The ledger with `index` (genesis is 1), if closed.
    pub fn ledger(&self, index: u32) -> Option<XrplLedger> {
        let g = lock(&self.inner);
        (index >= 1 && index as usize <= g.ledgers.len()).then(|| g.ledger(index).clone())
    }

    /// Account root at the last closed ledger (default when absent).
    pub fn account(&self, a: &[u8; 20]) -> XrplAccount {
        lock(&self.inner).state().get(a).cloned().unwrap_or_default()
    }

    /// XRP drops held by `account` after the ledger `state` names, for the
    /// reconciler's independent balance read.
    ///
    /// Pass a `StateReference` taken from [`Self::head`], [`Self::finalized`]
    /// or a closed [`XrplLedger`] (`height` is the ledger index). An account
    /// that does not exist at that ledger holds 0. Returns `StaleEvidence`
    /// when no closed ledger has that index or its hash differs, and
    /// `UnsupportedCapability` for any asset other than native XRP. See
    /// `balance_at_reads_each_closed_ledger_and_refuses_unknown_states`.
    pub fn balance_at(&self, state: &StateReference, account: &[u8; 20], asset: &AssetKind) -> OicResult<Amount> {
        if *asset != AssetKind::Native {
            return Err(OicError::unsupported("the XRPL simulator holds only native XRP"));
        }
        let g = lock(&self.inner);
        let index = u32::try_from(state.height)
            .ok()
            .filter(|i| *i >= 1 && *i as usize <= g.ledgers.len())
            .ok_or_else(|| OicError::stale_evidence("no closed ledger has this index"))?;
        if g.ledger(index).hash.as_slice() != state.hash.as_slice() {
            return Err(OicError::stale_evidence("state is not the closed ledger at this index"));
        }
        Ok(Amount(g.snapshots[(index - 1) as usize].get(account).map_or(0, |a| a.balance as u128)))
    }

    /// Hashes still queued, in queue order.
    pub fn pending(&self) -> Vec<ChainTxId> {
        lock(&self.inner).pending.iter().map(|q| tx_id(&q.hash)).collect()
    }

    /// Evidence from the honest source [`SOURCE_ID`] (see [`XrplEvidenceQuery`]).
    pub fn evidence(&self, query: &XrplEvidenceQuery) -> OicResult<EvidenceBundle> {
        self.evidence_from(&EvidenceSourceId::unchecked(SOURCE_ID), query)
    }

    /// Evidence as reported by `source`: the honest view, except for
    /// observations overridden with [`Self::set_lie`] (A30).
    pub fn evidence_from(&self, source: &EvidenceSourceId, query: &XrplEvidenceQuery) -> OicResult<EvidenceBundle> {
        let now = self.clock.now();
        lock(&self.inner).bundle(source, query, now)
    }

    /// Make `source` report `obs` for `hash`. The honest source cannot lie.
    pub fn set_lie(&self, source: &EvidenceSourceId, hash: [u8; 32], obs: TxObservation) -> OicResult<()> {
        if source.as_str() == SOURCE_ID {
            return Err(OicError::invalid_request("the honest simulator source cannot be configured to lie"));
        }
        lock(&self.inner).lies.entry(source.as_str().to_string()).or_default().insert(hash, obs);
        Ok(())
    }

    /// Make `source` honest again.
    pub fn clear_lies(&self, source: &EvidenceSourceId) {
        lock(&self.inner).lies.remove(source.as_str());
    }
}
