//! Simulated Bitcoin chain — DEVELOPMENT ONLY.
//!
//! Model:
//!
//! * A UTXO set. Genesis (height 0) holds one coinbase-shaped transaction
//!   paying [`FAUCET_OUTPUTS`] outputs of [`FAUCET_OUTPUT_VALUE`] sats to the
//!   faucet's P2WPKH script (key derived from the configured seed).
//! * Transactions are parsed with the pinned adapter decoder
//!   ([`oic_adapter_bitcoin::tx::Transaction`]) and must be canonical. Every
//!   input must spend a *confirmed* P2WPKH or P2TR output (chains of unconfirmed
//!   transactions are not modelled). A P2WPKH input carries the witness
//!   `[strict-DER low-s signature || SIGHASH_ALL, compressed key]`, verified
//!   against the BIP-143 digest; a P2TR input carries one 64-byte BIP-340
//!   key-path signature, verified under the output key against the BIP-341
//!   `SIGHASH_DEFAULT` digest. Other script types, script paths, annexes and
//!   sighash modes are refused as not modelled.
//! * Submission is an acknowledgement into the mempool, never inclusion
//!   (I10). Admission: not already known (`ResourceConflict`); outputs do not
//!   exceed inputs; fee of at least 1 sat/vB; an input already spent in the
//!   mempool is a conflict that succeeds only as a BIP-125 replacement (every
//!   conflicting transaction signals RBF, and the new one pays a higher
//!   absolute fee and fee rate than each); otherwise `ResourceConflict`.
//! * [`BitcoinSimulator::mine`] includes every mempool transaction in
//!   arrival order. [`BitcoinSimulator::reorg`] removes blocks above the
//!   finalized height, returns their transactions (except dropped ones) to
//!   the mempool, and mines replacement blocks with new hashes.
//! * Finality is depth: the finality view is the block
//!   [`finality_view_anchor`]`(head, finality_depth)`, and bundles taken
//!   there carry `commitment = `[`FINALITY_COMMITMENT`] (the profile's
//!   finality commitment), so the adapter treats one confirmation in that
//!   view as final.
//!
//! Use [`BitcoinSimulator::evidence`] with a [`BitcoinEvidenceQuery`] naming
//! the wallet scripts, transaction ids and outpoints the adapter will read;
//! it produces exactly the items `oic_adapter_bitcoin::evidence` documents.
//! `crates/chain-simulator/tests/bitcoin.rs` shows funding, building,
//! signing, submitting, mining, finality, RBF and reorgs end to end.

use crate::clock::SimClock;
use crate::{lock, sha256_parts, EVIDENCE_MAX_STALENESS_SECONDS, PROFILE_MAX_EVIDENCE_AGE_SECONDS, VERIFIER_VERSION};
use k256::ecdsa::{signature::hazmat::PrehashSigner, signature::hazmat::PrehashVerifier, Signature, SigningKey, VerifyingKey};
use oic_adapter_api::ChainProfile;
use oic_adapter_bitcoin::descriptor::WalletDescriptor;
use oic_adapter_bitcoin::evidence::{spent_key, tx_key, utxo_key, SpendObservation, TxObservation, UtxoEvidence, KEY_FEE_RATE, KEY_GENESIS_HASH};
use oic_adapter_bitcoin::tx::{txid_display, txid_from_display, OutPoint, Transaction, TxIn, TxOut, SEQUENCE_RBF};
use oic_adapter_bitcoin::{finality_view_anchor, network_binding_for_genesis, parse_witness_signature, ADAPTER_ID, VERSION_PSBT_P2TR, VERSION_PSBT_P2WPKH};
use oic_domain_types::*;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

/// `chain_profile_id` of [`BitcoinSimulator::profile`] and of every bundle.
pub const CHAIN_PROFILE_ID: &str = "bitcoin-devsim-v1";
/// `network_id` of [`BitcoinSimulator::profile`] and of every bundle.
pub const NETWORK_ID: &str = "bitcoin-devsim";
/// Evidence source id of the honest simulator view.
pub const SOURCE_ID: &str = "devsim-bitcoin";
/// Confirmations that make a transaction final unless [`BitcoinSimConfig::finality_depth`] says otherwise.
pub const DEFAULT_FINALITY_DEPTH: u64 = 3;
/// `commitment` of bundles anchored at the finality view.
pub const FINALITY_COMMITMENT: &str = "depth-final";
/// `commitment` of bundles anchored at the head.
pub const LATEST_COMMITMENT: &str = "latest";
/// Fee rate (sat/vB) published in evidence for builders.
pub const DEFAULT_FEE_RATE: u64 = 2;
/// Minimum relay fee rate (sat/vB) the mempool enforces.
pub const MIN_RELAY_FEE_RATE: u64 = 1;
/// Genesis outputs the faucet owns; each [`BitcoinSimulator::fund`] spends one.
pub const FAUCET_OUTPUTS: u32 = 64;
/// Value of each genesis faucet output, in sats; caps one `fund` call.
pub const FAUCET_OUTPUT_VALUE: u64 = 50 * 100_000_000;

/// `ChainTxId` (display-order txid) of an internal-order txid.
pub fn tx_id(txid: &[u8; 32]) -> ChainTxId {
    ChainTxId::unchecked(txid_display(txid))
}

/// Internal-order txid of a `ChainTxId`.
pub fn parse_tx_id(id: &ChainTxId) -> OicResult<[u8; 32]> {
    txid_from_display(id.as_str())
}

/// Simulator parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitcoinSimConfig {
    /// Seeds the faucet key and the genesis hash.
    pub seed: [u8; 32],
    /// Confirmations the finality view requires.
    pub finality_depth: u64,
    /// Fee rate published as `fee_rate` evidence, in sat/vB.
    pub fee_rate: u64,
    /// Whether [`BitcoinSimulator::profile`] also accepts P2TR (`rawtr()`)
    /// wallets. Off by default, which keeps the P2WPKH-only profile (and its
    /// hash) that existing enrollments pinned. Spends of P2TR outputs are
    /// validated either way.
    pub accept_taproot: bool,
}

impl Default for BitcoinSimConfig {
    fn default() -> Self {
        BitcoinSimConfig { seed: [0; 32], finality_depth: DEFAULT_FINALITY_DEPTH, fee_rate: DEFAULT_FEE_RATE, accept_taproot: false }
    }
}

impl BitcoinSimConfig {
    /// Default parameters with `seed`, which fixes the faucet key and genesis hash.
    pub fn with_seed(seed: [u8; 32]) -> Self {
        BitcoinSimConfig { seed, ..Default::default() }
    }
}

/// A transaction in a block, with the outputs it spent (empty for the genesis coinbase).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitcoinIncludedTx {
    /// Transaction id, internal byte order.
    pub txid: [u8; 32],
    /// The transaction.
    pub tx: Transaction,
    /// Fee paid, in satoshis.
    pub fee: u64,
    /// Outputs it spent, with their values and scripts.
    pub spent: Vec<(OutPoint, TxOut)>,
}

/// A mined block; indexers scan its transactions for deposits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitcoinBlock {
    /// Block height.
    pub height: u64,
    /// Block hash ([`crate::block_hash`]).
    pub hash: [u8; 32],
    /// Parent block hash.
    pub parent_hash: [u8; 32],
    /// Reorg counter when it was mined (0 before any reorg).
    pub fork: u64,
    /// Clock time when it was mined.
    pub timestamp: UnixSeconds,
    /// Included transactions, in order.
    pub transactions: Vec<BitcoinIncludedTx>,
}

/// Which block an evidence bundle is anchored at.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum BitcoinCommitment {
    /// The head block.
    #[default]
    Latest,
    /// [`finality_view_anchor`]`(head, finality_depth)`.
    Finality,
}

/// What a bundle contains beyond `genesis_hash` and `fee_rate`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct BitcoinEvidenceQuery {
    /// Block to anchor at.
    pub commitment: BitcoinCommitment,
    /// Every unspent output paying one of these scripts (`utxo:<txid>:<vout>`).
    pub scripts: Vec<Vec<u8>>,
    /// `tx:<txid>`.
    pub txids: Vec<[u8; 32]>,
    /// `spent:<txid>:<vout>` when the outpoint has been spent.
    pub outpoints: Vec<OutPoint>,
}

impl BitcoinEvidenceQuery {
    /// A query anchored at the head; add items with the builder methods below.
    pub fn latest() -> Self {
        Self::default()
    }
    /// A query anchored at the finality view, the only view in which the
    /// adapter reports `Finalized` after one confirmation.
    pub fn finality() -> Self {
        BitcoinEvidenceQuery { commitment: BitcoinCommitment::Finality, ..Default::default() }
    }
    /// Include every unspent output paying `s` (the builder needs the wallet script).
    pub fn script(mut self, s: &[u8]) -> Self {
        self.scripts.push(s.to_vec());
        self
    }
    /// Include `tx:<txid>` for an internal-order txid.
    pub fn tx(mut self, txid: [u8; 32]) -> Self {
        self.txids.push(txid);
        self
    }
    /// Include `tx:<txid>` for a display-order `ChainTxId`; refuses malformed ids.
    pub fn tx_id(self, id: &ChainTxId) -> OicResult<Self> {
        Ok(self.tx(parse_tx_id(id)?))
    }
    /// Include `spent:<txid>:<vout>` when `o` has been spent (`prove_invalidation` reads it).
    pub fn outpoint(mut self, o: OutPoint) -> Self {
        self.outpoints.push(o);
        self
    }
}

/// `(output, creation height)` by outpoint.
type Utxos = BTreeMap<OutPoint, (TxOut, u64)>;

#[derive(Clone, Debug)]
struct Pending {
    included: BitcoinIncludedTx,
    vsize: u64,
}

fn vsize(tx: &Transaction) -> u64 {
    let base = tx.encode_without_witness().len() as u64;
    let total = tx.encode().len() as u64;
    (base * 3 + total).div_ceil(4)
}

fn signals_rbf(tx: &Transaction) -> bool {
    tx.inputs.iter().any(|i| i.sequence < 0xffff_fffe)
}

struct Inner {
    cfg: BitcoinSimConfig,
    genesis_hash: [u8; 32],
    blocks: Vec<BitcoinBlock>,
    /// UTXO set after each block.
    snapshots: Vec<Utxos>,
    mempool: Vec<Pending>,
    fork: u64,
    lies: BTreeMap<String, BTreeMap<[u8; 32], TxObservation>>,
}

impl Inner {
    fn head(&self) -> &BitcoinBlock {
        self.blocks.last().expect("genesis")
    }

    fn utxos(&self) -> &Utxos {
        self.snapshots.last().expect("genesis")
    }

    fn finalized_height(&self) -> u64 {
        finality_view_anchor(self.head().height, self.cfg.finality_depth)
    }

    fn known(&self, txid: &[u8; 32]) -> bool {
        self.mempool.iter().any(|p| &p.included.txid == txid) || self.blocks.iter().any(|b| b.transactions.iter().any(|t| &t.txid == txid))
    }

    /// Validate `tx` against the confirmed UTXO set (signatures included);
    /// returns the spent outputs and fee.
    fn check(&self, tx: &Transaction) -> OicResult<BitcoinIncludedTx> {
        let utxos = self.utxos();
        let mut seen = BTreeSet::new();
        let mut spent = Vec::with_capacity(tx.inputs.len());
        for (i, input) in tx.inputs.iter().enumerate() {
            if !seen.insert(input.prevout) {
                return Err(OicError::unverifiable(format!("input {i} spends an outpoint twice")));
            }
            let (out, _) = utxos
                .get(&input.prevout)
                .ok_or_else(|| OicError::resource_conflict(format!("input {i} ({}) is not a confirmed unspent output", input.prevout.display())))?;
            spent.push((input.prevout, out.clone()));
        }
        let spent_outputs: Vec<TxOut> = spent.iter().map(|(_, o)| o.clone()).collect();
        for (i, (input, out)) in tx.inputs.iter().zip(&spent_outputs).enumerate() {
            if !input.script_sig.is_empty() {
                return Err(OicError::unverifiable(format!("input {i} has a scriptSig for a native SegWit spend")));
            }
            match out.script_pubkey.as_slice() {
                [0x00, 0x14, rest @ ..] if rest.len() == 20 => {
                    let kh: [u8; 20] = rest.try_into().expect("20");
                    let [sig, pk] = input.witness.as_slice() else {
                        return Err(OicError::invalid_signature(format!("input {i} witness must be [signature, public key]")));
                    };
                    if oic_adapter_bitcoin::wire::hash160(pk) != kh {
                        return Err(OicError::invalid_signature(format!("input {i} witness key does not hash to the spent script")));
                    }
                    let s = parse_witness_signature(sig)?;
                    let vk = VerifyingKey::from_sec1_bytes(pk).map_err(|_| OicError::invalid_signature(format!("input {i} witness key is not a secp256k1 point")))?;
                    let digest = tx.p2wpkh_sighash_all(i, &kh, out.value)?;
                    vk.verify_prehash(&digest, &s).map_err(|_| OicError::invalid_signature(format!("input {i} signature does not verify")))?;
                }
                [0x51, 0x20, output_key @ ..] if output_key.len() == 32 => {
                    // Key-path spend under SIGHASH_DEFAULT: the witness is one
                    // 64-byte BIP-340 signature over the BIP-341 digest.
                    let [sig] = input.witness.as_slice() else {
                        return Err(OicError::invalid_signature(format!("input {i} witness must be one key-path signature (script paths and annexes are not modelled)")));
                    };
                    let s = k256::schnorr::Signature::try_from(sig.as_slice())
                        .map_err(|_| OicError::invalid_signature(format!("input {i} key-path signature must be 64 bytes (SIGHASH_DEFAULT only)")))?;
                    let vk = k256::schnorr::VerifyingKey::from_bytes(output_key).map_err(|_| OicError::invalid_signature(format!("input {i} spends an invalid output key")))?;
                    let digest = tx.taproot_key_path_sighash_default(i, &spent_outputs)?;
                    vk.verify_raw(&digest, &s).map_err(|_| OicError::invalid_signature(format!("input {i} signature does not verify")))?;
                }
                _ => return Err(OicError::unsupported(format!("input {i} spends neither a P2WPKH nor a P2TR output (not modelled)"))),
            }
        }
        let total_in = spent.iter().try_fold(0u64, |a, (_, o)| a.checked_add(o.value)).ok_or_else(|| crate::overflow("input total"))?;
        let total_out = tx.outputs.iter().try_fold(0u64, |a, o| a.checked_add(o.value)).ok_or_else(|| crate::overflow("output total"))?;
        let fee = total_in.checked_sub(total_out).ok_or_else(|| OicError::unverifiable("outputs exceed inputs"))?;
        if fee < vsize(tx) * MIN_RELAY_FEE_RATE {
            return Err(OicError::budget(format!("fee {fee} is below the minimum relay fee for {} vB", vsize(tx))));
        }
        Ok(BitcoinIncludedTx { txid: tx.txid(), tx: tx.clone(), fee, spent })
    }

    fn submit(&mut self, bytes: &[u8]) -> OicResult<ChainTxId> {
        let tx = Transaction::decode(bytes)?;
        if tx.encode() != bytes {
            return Err(OicError::unverifiable("transaction bytes are not canonical"));
        }
        let txid = tx.txid();
        if self.known(&txid) {
            return Err(OicError::resource_conflict(format!("transaction {} is already known", txid_display(&txid))));
        }
        let included = self.check(&tx)?;
        let size = vsize(&tx);
        let inputs: BTreeSet<OutPoint> = tx.inputs.iter().map(|i| i.prevout).collect();
        let conflicts: Vec<usize> = (0..self.mempool.len()).filter(|&k| self.mempool[k].included.tx.inputs.iter().any(|i| inputs.contains(&i.prevout))).collect();
        for &k in &conflicts {
            let old = &self.mempool[k];
            // Compare fee rates exactly: fee/vsize > old_fee/old_vsize.
            let better = included.fee > old.included.fee && (included.fee as u128) * (old.vsize as u128) > (old.included.fee as u128) * (size as u128);
            if !signals_rbf(&old.included.tx) || !better {
                return Err(OicError::resource_conflict(format!(
                    "input conflicts with mempool transaction {} and is not a valid BIP-125 replacement",
                    txid_display(&old.included.txid)
                )));
            }
        }
        for k in conflicts.into_iter().rev() {
            self.mempool.remove(k);
        }
        self.mempool.push(Pending { included, vsize: size });
        Ok(tx_id(&txid))
    }

    fn mine(&mut self, timestamp: UnixSeconds) -> BitcoinBlock {
        let parent = self.head().clone();
        let height = parent.height + 1;
        let mut utxos = self.utxos().clone();
        let mut transactions = Vec::new();
        for p in std::mem::take(&mut self.mempool) {
            // Admission already checked against the confirmed set and mempool
            // conflicts; a reorg may have invalidated a returned transaction.
            if p.included.spent.iter().any(|(o, _)| !utxos.contains_key(o)) {
                continue;
            }
            for (o, _) in &p.included.spent {
                utxos.remove(o);
            }
            for (vout, out) in p.included.tx.outputs.iter().enumerate() {
                utxos.insert(OutPoint { txid: p.included.txid, vout: vout as u32 }, (out.clone(), height));
            }
            transactions.push(p.included);
        }
        let ids: Vec<&[u8]> = transactions.iter().map(|t| t.txid.as_slice()).collect();
        let hash = crate::block_hash(&parent.hash, height, &ids, self.fork);
        let block = BitcoinBlock { height, hash, parent_hash: parent.hash, fork: self.fork, timestamp, transactions };
        self.blocks.push(block.clone());
        self.snapshots.push(utxos);
        block
    }

    fn reorg(&mut self, depth: u64, drop: &[ChainTxId], timestamp: UnixSeconds) -> OicResult<Vec<BitcoinBlock>> {
        let head = self.head().height;
        if depth == 0 {
            return Err(OicError::invalid_request("reorg depth must be at least 1"));
        }
        if depth > head - self.finalized_height() {
            return Err(OicError::resource_conflict(format!("reorg of depth {depth} from head {head} would cross the finalized height {}", self.finalized_height())));
        }
        let drop: BTreeSet<[u8; 32]> = drop.iter().map(parse_tx_id).collect::<OicResult<_>>()?;
        let fork_point = (head - depth) as usize;
        let removed: Vec<BitcoinBlock> = self.blocks[fork_point + 1..].to_vec();
        let removed_ids: BTreeSet<[u8; 32]> = removed.iter().flat_map(|b| b.transactions.iter().map(|t| t.txid)).collect();
        if let Some(missing) = drop.iter().find(|h| !removed_ids.contains(*h)) {
            return Err(OicError::invalid_request(format!("tx {} to drop is not in the reorganised blocks", txid_display(missing))));
        }
        self.blocks.truncate(fork_point + 1);
        self.snapshots.truncate(fork_point + 1);
        self.fork += 1;
        let old = std::mem::take(&mut self.mempool);
        for t in removed.iter().flat_map(|b| b.transactions.iter()).filter(|t| !drop.contains(&t.txid)) {
            self.mempool.push(Pending { vsize: vsize(&t.tx), included: t.clone() });
        }
        for p in old {
            if !self.mempool.iter().any(|q| q.included.spent.iter().any(|(o, _)| p.included.spent.iter().any(|(po, _)| po == o))) {
                self.mempool.push(p);
            }
        }
        Ok((0..depth).map(|_| self.mine(timestamp)).collect())
    }

    fn view_height(&self, c: BitcoinCommitment) -> u64 {
        match c {
            BitcoinCommitment::Latest => self.head().height,
            BitcoinCommitment::Finality => self.finalized_height(),
        }
    }

    fn observation(&self, view: u64, txid: &[u8; 32]) -> TxObservation {
        for b in &self.blocks[..=view as usize] {
            if let Some(t) = b.transactions.iter().find(|t| &t.txid == txid) {
                return TxObservation { included: true, block_height: b.height, block_hash: Bytes(b.hash.to_vec()), confirmations: view - b.height + 1, fee_sats: t.fee };
            }
        }
        TxObservation { included: false, block_height: 0, block_hash: Bytes(vec![]), confirmations: 0, fee_sats: 0 }
    }

    fn spend(&self, view: u64, o: &OutPoint) -> Option<SpendObservation> {
        for b in &self.blocks[..=view as usize] {
            if let Some(t) = b.transactions.iter().find(|t| t.spent.iter().any(|(s, _)| s == o)) {
                return Some(SpendObservation { spending_txid: Bytes(t.txid.to_vec()), confirmations: view - b.height + 1 });
            }
        }
        if view == self.head().height {
            if let Some(p) = self.mempool.iter().find(|p| p.included.spent.iter().any(|(s, _)| s == o)) {
                return Some(SpendObservation { spending_txid: Bytes(p.included.txid.to_vec()), confirmations: 0 });
            }
        }
        None
    }

    fn bundle(&self, source: &EvidenceSourceId, q: &BitcoinEvidenceQuery, now: UnixSeconds) -> OicResult<EvidenceBundle> {
        let view = self.view_height(q.commitment);
        let block = &self.blocks[view as usize];
        let snap = &self.snapshots[view as usize];
        let mut items = BTreeMap::new();
        items.insert(KEY_GENESIS_HASH.to_string(), Bytes(self.genesis_hash.to_vec()));
        items.insert(KEY_FEE_RATE.to_string(), Bytes(self.cfg.fee_rate.to_be_bytes().to_vec()));
        for s in &q.scripts {
            for (o, (out, h)) in snap.iter().filter(|(_, (out, _))| &out.script_pubkey == s) {
                let u = UtxoEvidence { value: out.value, script_pubkey: Bytes(out.script_pubkey.clone()), height: *h, confirmations: view - h + 1 };
                items.insert(utxo_key(o), canon(&u)?);
            }
        }
        let lies = self.lies.get(source.as_str());
        for t in &q.txids {
            let obs = match lies.and_then(|l| l.get(t)) {
                Some(lie) => lie.clone(),
                None => self.observation(view, t),
            };
            items.insert(tx_key(t), canon(&obs)?);
        }
        for o in &q.outpoints {
            if let Some(s) = self.spend(view, o) {
                items.insert(spent_key(o), canon(&s)?);
            }
        }
        let commitment = match q.commitment {
            BitcoinCommitment::Latest => LATEST_COMMITMENT,
            BitcoinCommitment::Finality => FINALITY_COMMITMENT,
        };
        Ok(EvidenceBundle { attestations: Vec::new(),
            chain_profile_id: ChainProfileId::unchecked(CHAIN_PROFILE_ID),
            network_id: NetworkId::unchecked(NETWORK_ID),
            state: StateReference { height: view, hash: Bytes(block.hash.to_vec()), commitment: commitment.to_string() },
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

/// Sign every input of `tx` as a P2WPKH spend by `sk` with
/// `SIGHASH_ALL`; `values[i]` is the amount input `i` spends. The witness
/// is `[strict-DER low-s signature || 0x01, compressed key]`.
pub fn sign_p2wpkh(sk: &SigningKey, tx: &mut Transaction, values: &[u64]) -> OicResult<()> {
    if values.len() != tx.inputs.len() {
        return Err(OicError::invalid_request("one value per input is required"));
    }
    let pk = sk.verifying_key().to_encoded_point(true).as_bytes().to_vec();
    let kh = oic_adapter_bitcoin::wire::hash160(&pk);
    let digests: Vec<[u8; 32]> = (0..tx.inputs.len()).map(|i| tx.p2wpkh_sighash_all(i, &kh, values[i])).collect::<OicResult<_>>()?;
    for (input, d) in tx.inputs.iter_mut().zip(digests) {
        let s: Signature = sk.sign_prehash(&d).map_err(|_| OicError::internal("secp256k1 signing failed"))?;
        let s = s.normalize_s().unwrap_or(s);
        let mut der = s.to_der().as_bytes().to_vec();
        der.push(0x01);
        input.witness = vec![der, pk.clone()];
    }
    Ok(())
}

/// The P2WPKH (`wpkh()`) script of a key.
pub fn script_of(sk: &SigningKey) -> Vec<u8> {
    WalletDescriptor::from_public_key(sk.verifying_key().to_encoded_point(true).as_bytes()).expect("compressed key").script_pubkey()
}

/// The simulator. `Send + Sync`; share it through an `Arc`.
pub struct BitcoinSimulator {
    inner: Mutex<Inner>,
    clock: SimClock,
    faucet: SigningKey,
}

impl BitcoinSimulator {
    /// A chain at genesis (height 0) whose faucet owns [`FAUCET_OUTPUTS`]
    /// outputs of [`FAUCET_OUTPUT_VALUE`] sats. Fails when `finality_depth`
    /// or `fee_rate` is zero.
    pub fn new(cfg: BitcoinSimConfig, clock: SimClock) -> OicResult<Self> {
        if cfg.finality_depth == 0 || cfg.fee_rate == 0 {
            return Err(OicError::invalid_request("finality_depth and fee_rate must be at least 1"));
        }
        let mut counter = 0u32;
        let faucet = loop {
            let k = sha256_parts(&[b"oic-devsim-bitcoin-faucet", &cfg.seed, &counter.to_be_bytes()]);
            if let Ok(sk) = SigningKey::from_bytes(&k.into()) {
                break sk;
            }
            counter += 1;
        };
        let faucet_script = script_of(&faucet);
        let mut script_sig = b"oic-devsim-bitcoin genesis ".to_vec();
        script_sig.extend_from_slice(&cfg.seed);
        let coinbase = Transaction {
            version: 2,
            inputs: vec![TxIn { prevout: OutPoint { txid: [0; 32], vout: u32::MAX }, script_sig, sequence: u32::MAX, witness: vec![] }],
            outputs: (0..FAUCET_OUTPUTS).map(|_| TxOut { value: FAUCET_OUTPUT_VALUE, script_pubkey: faucet_script.clone() }).collect(),
            lock_time: 0,
        };
        let txid = coinbase.txid();
        let utxos: Utxos = coinbase.outputs.iter().enumerate().map(|(v, o)| (OutPoint { txid, vout: v as u32 }, (o.clone(), 0))).collect();
        let genesis_hash = sha256_parts(&[b"oic-devsim-bitcoin-genesis", &cfg.seed, &txid]);
        let genesis = BitcoinBlock {
            height: 0,
            hash: genesis_hash,
            parent_hash: [0; 32],
            fork: 0,
            timestamp: clock.now(),
            transactions: vec![BitcoinIncludedTx { txid, tx: coinbase, fee: 0, spent: vec![] }],
        };
        let inner = Inner { cfg, genesis_hash, blocks: vec![genesis], snapshots: vec![utxos], mempool: vec![], fork: 0, lies: BTreeMap::new() };
        Ok(BitcoinSimulator { inner: Mutex::new(inner), clock, faucet })
    }

    /// The clock that stamps blocks and `observed_at`; advance it to age evidence.
    pub fn clock(&self) -> &SimClock {
        &self.clock
    }

    /// The parameters the simulator was built with.
    pub fn config(&self) -> BitcoinSimConfig {
        lock(&self.inner).cfg.clone()
    }

    /// The enrolled development profile: adapter `bitcoin`, genesis-hash
    /// binding, finality commitment [`FINALITY_COMMITMENT`].
    pub fn profile(&self) -> ChainProfile {
        let g = lock(&self.inner);
        ChainProfile { evidence_sources: Vec::new(),
            chain_profile_id: ChainProfileId::unchecked(CHAIN_PROFILE_ID),
            adapter_id: AdapterId::unchecked(ADAPTER_ID),
            network_id: NetworkId::unchecked(NETWORK_ID),
            network_binding: network_binding_for_genesis(&g.genesis_hash),
            display_name: "OIC Bitcoin development simulator — DEVELOPMENT ONLY".into(),
            accepted_versions: if g.cfg.accept_taproot {
                vec![VERSION_PSBT_P2WPKH.to_string(), VERSION_PSBT_P2TR.to_string()]
            } else {
                vec![VERSION_PSBT_P2WPKH.to_string()]
            },
            finality_commitment: FINALITY_COMMITMENT.to_string(),
            finality_depth: g.cfg.finality_depth,
            max_evidence_age_seconds: PROFILE_MAX_EVIDENCE_AGE_SECONDS,
            accepted_trust_levels: vec![EvidenceTrustLevel::DevelopmentSimulator],
        }
    }

    /// The faucet's P2WPKH script.
    pub fn faucet_script(&self) -> Vec<u8> {
        script_of(&self.faucet)
    }

    /// Pay `value` sats to `script` from one faucet output (with change back
    /// to the faucet), submitted to the mempool; mine to confirm it.
    pub fn fund(&self, script: &[u8], value: u64) -> OicResult<ChainTxId> {
        oic_adapter_bitcoin::script::classify(script)?;
        let mut g = lock(&self.inner);
        let fee = 200 * g.cfg.fee_rate;
        let need = value.checked_add(fee).ok_or_else(|| crate::overflow("fund amount"))?;
        let faucet_script = script_of(&self.faucet);
        let busy: BTreeSet<OutPoint> = g.mempool.iter().flat_map(|p| p.included.spent.iter().map(|(o, _)| *o)).collect();
        let (o, (out, _)) = g
            .utxos()
            .iter()
            .find(|(o, (out, _))| out.script_pubkey == faucet_script && out.value >= need && !busy.contains(o))
            .map(|(o, v)| (*o, v.clone()))
            .ok_or_else(|| OicError::budget("no confirmed faucet output can fund this amount"))?;
        let mut outputs = vec![TxOut { value, script_pubkey: script.to_vec() }];
        let change = out.value - need;
        if change >= oic_adapter_bitcoin::script::dust_threshold(&faucet_script) {
            outputs.push(TxOut { value: change, script_pubkey: faucet_script });
        }
        let mut tx = Transaction { version: 2, inputs: vec![TxIn { prevout: o, script_sig: vec![], sequence: SEQUENCE_RBF, witness: vec![] }], outputs, lock_time: 0 };
        sign_p2wpkh(&self.faucet, &mut tx, &[out.value])?;
        g.submit(&tx.encode())
    }

    /// Hand signed bytes to the mempool (see the module docs for admission).
    pub fn submit(&self, signed_bytes: &[u8]) -> OicResult<ChainTxId> {
        lock(&self.inner).submit(signed_bytes)
    }

    /// Mine one block containing every mempool transaction.
    pub fn mine(&self) -> OicResult<BitcoinBlock> {
        let now = self.clock.now();
        Ok(lock(&self.inner).mine(now))
    }

    /// Mine `n` blocks in order (see [`Self::mine`]).
    pub fn mine_blocks(&self, n: u64) -> OicResult<Vec<BitcoinBlock>> {
        (0..n).map(|_| self.mine()).collect()
    }

    /// Remove the last `depth` blocks (refused if that crosses the finalized
    /// height), return their transactions except `drop_tx_ids` to the
    /// mempool, and mine `depth` replacement blocks with new hashes.
    pub fn reorg(&self, depth: u64, drop_tx_ids: &[ChainTxId]) -> OicResult<Vec<BitcoinBlock>> {
        let now = self.clock.now();
        let mut g = lock(&self.inner);
        let mut scratch = Inner {
            cfg: g.cfg.clone(),
            genesis_hash: g.genesis_hash,
            blocks: g.blocks.clone(),
            snapshots: g.snapshots.clone(),
            mempool: g.mempool.clone(),
            fork: g.fork,
            lies: BTreeMap::new(),
        };
        let mined = scratch.reorg(depth, drop_tx_ids, now)?;
        g.blocks = scratch.blocks;
        g.snapshots = scratch.snapshots;
        g.mempool = scratch.mempool;
        g.fork = scratch.fork;
        Ok(mined)
    }

    /// The head block, `commitment = "latest"`.
    pub fn head(&self) -> StateReference {
        let g = lock(&self.inner);
        let b = g.head();
        StateReference { height: b.height, hash: Bytes(b.hash.to_vec()), commitment: LATEST_COMMITMENT.into() }
    }

    /// The finality view: [`finality_view_anchor`]`(head, finality_depth)`.
    pub fn finalized(&self) -> StateReference {
        let g = lock(&self.inner);
        let b = &g.blocks[g.finalized_height() as usize];
        StateReference { height: b.height, hash: Bytes(b.hash.to_vec()), commitment: FINALITY_COMMITMENT.into() }
    }

    /// The canonical block at `height`, if any.
    pub fn block(&self, height: u64) -> Option<BitcoinBlock> {
        lock(&self.inner).blocks.get(height as usize).cloned()
    }

    /// Display-order txids in the mempool, in arrival order.
    pub fn mempool(&self) -> Vec<ChainTxId> {
        lock(&self.inner).mempool.iter().map(|p| tx_id(&p.included.txid)).collect()
    }

    /// Confirmed unspent outputs paying `script` at the head.
    pub fn utxos(&self, script: &[u8]) -> Vec<(OutPoint, TxOut)> {
        lock(&self.inner).utxos().iter().filter(|(_, (o, _))| o.script_pubkey == script).map(|(k, (o, _))| (*k, o.clone())).collect()
    }

    /// Sum of outputs paying `script` at a canonical block. A state whose
    /// hash is not the canonical block at its height fails with
    /// `StaleEvidence`; a non-native asset with `UnsupportedCapability`.
    pub fn balance_at(&self, state: &StateReference, script: &[u8], asset: &AssetKind) -> OicResult<Amount> {
        if *asset != AssetKind::Native {
            return Err(OicError::unsupported("the Bitcoin simulator holds only native BTC"));
        }
        let g = lock(&self.inner);
        let b = g.blocks.get(state.height as usize).ok_or_else(|| OicError::stale_evidence("state is above the head"))?;
        if b.hash.as_slice() != state.hash.as_slice() {
            return Err(OicError::stale_evidence("state is not on the canonical chain"));
        }
        let snap = &g.snapshots[state.height as usize];
        Ok(Amount(snap.values().filter(|(o, _)| o.script_pubkey == script).map(|(o, _)| o.value as u128).sum()))
    }

    /// Evidence from the honest source [`SOURCE_ID`] (see [`BitcoinEvidenceQuery`]).
    pub fn evidence(&self, query: &BitcoinEvidenceQuery) -> OicResult<EvidenceBundle> {
        self.evidence_from(&EvidenceSourceId::unchecked(SOURCE_ID), query)
    }

    /// Evidence as reported by `source`: the honest view, except for
    /// observations overridden with [`Self::set_lie`] (A30).
    pub fn evidence_from(&self, source: &EvidenceSourceId, query: &BitcoinEvidenceQuery) -> OicResult<EvidenceBundle> {
        let now = self.clock.now();
        lock(&self.inner).bundle(source, query, now)
    }

    /// Make `source` report `obs` for `txid`. The honest source cannot lie.
    pub fn set_lie(&self, source: &EvidenceSourceId, txid: [u8; 32], obs: TxObservation) -> OicResult<()> {
        if source.as_str() == SOURCE_ID {
            return Err(OicError::invalid_request("the honest simulator source cannot be configured to lie"));
        }
        lock(&self.inner).lies.entry(source.as_str().to_string()).or_default().insert(txid, obs);
        Ok(())
    }

    /// Make `source` honest again.
    pub fn clear_lies(&self, source: &EvidenceSourceId) {
        lock(&self.inner).lies.remove(source.as_str());
    }
}
