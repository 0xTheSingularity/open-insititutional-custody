//! Evidence item keys and value formats the Bitcoin adapter reads.
//!
//! An evidence source (the chain simulator, or a validating node behind the
//! evidence service) fills `EvidenceBundle.items` with these keys; the
//! adapter never asks the network itself. Hex in keys is lowercase; txids in
//! keys are in display (reversed) order, as Bitcoin Core prints them.
//!
//! | key | value |
//! |---|---|
//! | `genesis_hash` | 32-byte genesis block hash, internal byte order (for `identify_network`) |
//! | `fee_rate` | 8-byte big-endian fee rate in sat/vB the builder pays |
//! | `utxo:<txid>:<vout>` | canonical [`UtxoEvidence`]: an unspent output at the evidence block |
//! | `tx:<txid>` | canonical [`TxObservation`] for one transaction |
//! | `spent:<txid>:<vout>` | canonical [`SpendObservation`]: which transaction spent an outpoint |
//!
//! Read them with [`get_utxo`], [`get_tx_observation`] and
//! [`get_spend`]; a missing or malformed item fails with `StaleEvidence`,
//! so absence never passes as "no conflict".

use crate::tx::OutPoint;
use oic_domain_types::{Bytes, EvidenceBundle, OicError, OicResult};
use serde::{Deserialize, Serialize};

/// Key of the 32-byte genesis hash `identify_network` compares with the profile.
pub const KEY_GENESIS_HASH: &str = "genesis_hash";
/// Key of the 8-byte big-endian sat/vB fee rate `build_candidate` pays.
pub const KEY_FEE_RATE: &str = "fee_rate";

/// `utxo:<txid>:<vout>`.
pub fn utxo_key(o: &OutPoint) -> String {
    format!("utxo:{}", o.display())
}

/// `tx:<txid>` for an internal-order txid.
pub fn tx_key(txid: &[u8; 32]) -> String {
    format!("tx:{}", crate::tx::txid_display(txid))
}

/// `spent:<txid>:<vout>`.
pub fn spent_key(o: &OutPoint) -> String {
    format!("spent:{}", o.display())
}

/// An unspent output as the evidence source validated it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UtxoEvidence {
    /// Output value in satoshis; the PSBT's witness UTXO must claim the same.
    pub value: u64,
    /// Output script; inputs must spend the wallet's own `wpkh()` script.
    pub script_pubkey: Bytes,
    /// Height of the block that created it.
    pub height: u64,
    /// Blocks from that block to the evidence head, inclusive (0 = mempool).
    pub confirmations: u64,
}

/// Status of one transaction at the evidence head.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxObservation {
    /// Whether the transaction is in a block on the best chain.
    pub included: bool,
    /// Inclusion height; must not exceed the evidence head.
    pub block_height: u64,
    /// 32 bytes when `included`.
    pub block_hash: Bytes,
    /// Blocks from the inclusion block to the evidence head, inclusive.
    pub confirmations: u64,
    /// `sum(inputs) - sum(outputs)` in satoshis, as the source computed it.
    pub fee_sats: u64,
}

/// Which transaction spent an outpoint, and how deeply.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpendObservation {
    /// Internal-order txid of the spender (32 bytes).
    pub spending_txid: Bytes,
    /// Confirmations of the spending transaction (0 = mempool only).
    pub confirmations: u64,
}

/// Raw bytes of item `key`, or `StaleEvidence` when it is absent.
pub fn get_item<'a>(ev: &'a EvidenceBundle, key: &str) -> OicResult<&'a [u8]> {
    ev.items
        .get(key)
        .map(|b| b.as_slice())
        .ok_or_else(|| OicError::stale_evidence(format!("required evidence item `{key}` is missing")))
}

/// 8-byte big-endian integer item.
pub fn get_u64(ev: &EvidenceBundle, key: &str) -> OicResult<u64> {
    let b: [u8; 8] = get_item(ev, key)?.try_into().map_err(|_| OicError::stale_evidence(format!("evidence item `{key}` must be 8 bytes")))?;
    Ok(u64::from_be_bytes(b))
}

fn decode<T: for<'de> Deserialize<'de>>(ev: &EvidenceBundle, key: &str, what: &str) -> OicResult<T> {
    oic_canonical_encoding::from_canonical_bytes(get_item(ev, key)?)
        .map_err(|e| OicError::stale_evidence(format!("evidence item `{key}` is not a canonical {what}: {}", e.detail)))
}

/// The validated UTXO for `o`.
pub fn get_utxo(ev: &EvidenceBundle, o: &OutPoint) -> OicResult<UtxoEvidence> {
    decode(ev, &utxo_key(o), "UtxoEvidence")
}

/// The observation for `txid`; checks the block hash length when included.
pub fn get_tx_observation(ev: &EvidenceBundle, txid: &[u8; 32]) -> OicResult<TxObservation> {
    let key = tx_key(txid);
    let obs: TxObservation = decode(ev, &key, "TxObservation")?;
    if obs.included && obs.block_hash.len() != 32 {
        return Err(OicError::stale_evidence(format!("evidence item `{key}` block_hash must be 32 bytes")));
    }
    Ok(obs)
}

/// The spend observation for `o`; checks the spender txid length.
pub fn get_spend(ev: &EvidenceBundle, o: &OutPoint) -> OicResult<SpendObservation> {
    let key = spent_key(o);
    let s: SpendObservation = decode(ev, &key, "SpendObservation")?;
    if s.spending_txid.len() != 32 {
        return Err(OicError::stale_evidence(format!("evidence item `{key}` spending_txid must be 32 bytes")));
    }
    Ok(s)
}

/// Every `utxo:` item in the bundle, in key order, with its outpoint.
pub fn all_utxos(ev: &EvidenceBundle) -> OicResult<Vec<(OutPoint, UtxoEvidence)>> {
    let mut out = Vec::new();
    for key in ev.items.keys().filter(|k| k.starts_with("utxo:")) {
        let rest = &key["utxo:".len()..];
        let (txid, vout) = rest.split_once(':').ok_or_else(|| OicError::stale_evidence(format!("malformed evidence key `{key}`")))?;
        let o = OutPoint {
            txid: crate::tx::txid_from_display(txid).map_err(|_| OicError::stale_evidence(format!("malformed txid in `{key}`")))?,
            vout: vout.parse().map_err(|_| OicError::stale_evidence(format!("malformed vout in `{key}`")))?,
        };
        if utxo_key(&o) != *key {
            return Err(OicError::stale_evidence(format!("evidence key `{key}` is not canonical")));
        }
        out.push((o, get_utxo(ev, &o)?));
    }
    Ok(out)
}
