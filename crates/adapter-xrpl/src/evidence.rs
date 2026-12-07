//! Evidence item keys and value formats the XRPL adapter reads.
//!
//! An evidence source (the chain simulator, or a rippled/Clio node behind
//! the evidence service) fills `EvidenceBundle.items` with these keys, read
//! from the latest *validated* ledger; the adapter never asks the network
//! itself.
//!
//! | key | value |
//! |---|---|
//! | `network_id` | 4-byte big-endian XRPL NetworkID (for `identify_network`) |
//! | `ledger` | canonical [`LedgerEvidence`]: validated index, base fee, reserves |
//! | `account:<classic address>` | canonical [`AccountEvidence`] for the sender or destination |
//! | `tx:<HASH>` | canonical [`TxObservation`] for one transaction id (upper-case hex) |
//!
//! Read them with [`get_ledger`], [`get_account`] and
//! [`get_tx_observation`]; a missing or malformed item fails with
//! `StaleEvidence`, so absence never passes as "account has no flags".
//! An account that does not exist on the ledger is an item with
//! `exists: false`, not a missing item.

use crate::address::encode_classic;
use oic_domain_types::{Bytes, EvidenceBundle, OicError, OicResult};
use serde::{Deserialize, Serialize};

/// Key of the 4-byte NetworkID item `identify_network` compares with the profile.
pub const KEY_NETWORK_ID: &str = "network_id";
/// Key of the canonical [`LedgerEvidence`] item.
pub const KEY_LEDGER: &str = "ledger";

/// `lsfRequireDestTag`: payments to this account must carry a destination tag.
pub const LSF_REQUIRE_DEST_TAG: u32 = 0x0002_0000;
/// `lsfDisableMaster`: the master key cannot sign for this account.
pub const LSF_DISABLE_MASTER: u32 = 0x0010_0000;
/// `lsfDepositAuth`: only preauthorized senders may pay this account.
pub const LSF_DEPOSIT_AUTH: u32 = 0x0100_0000;

/// `account:<classic address>`.
pub fn account_key(id: &[u8; 20]) -> String {
    format!("account:{}", encode_classic(id))
}

/// `tx:<HASH>` with the hash in upper-case hex.
pub fn tx_key(hash: &[u8; 32]) -> String {
    format!("tx:{}", crate::codec::tx_hash_display(hash))
}

/// The validated ledger the bundle was read at, and its fee schedule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerEvidence {
    /// Index of the validated ledger the bundle was read at.
    pub validated_ledger_index: u32,
    /// Transaction cost the builder pays, in drops.
    pub base_fee_drops: u64,
    /// Base account reserve, in drops; a payment that creates the destination
    /// account must send at least this much.
    pub reserve_base_drops: u64,
    /// Reserve per owned object, in drops; the sender's reserve is
    /// `reserve_base_drops + owner_count * reserve_increment_drops`.
    pub reserve_increment_drops: u64,
}

/// An account root at the validated ledger.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountEvidence {
    /// False when no AccountRoot exists; every other field is then zero/empty.
    pub exists: bool,
    /// Account balance, in drops; above the reserve it must cover amount plus
    /// fee.
    pub balance_drops: u64,
    /// Next sequence number the account will use.
    pub sequence: u32,
    /// Number of ledger objects the account owns.
    pub owner_count: u32,
    /// AccountRoot `Flags` (`lsf*`).
    pub flags: u32,
    /// AccountID of a `RegularKey`, if one is set.
    pub regular_key: Option<Bytes>,
    /// True when a `SignerList` is attached.
    pub signer_list: bool,
}

/// Status of one transaction id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxObservation {
    /// Whether the server knows the transaction.
    pub found: bool,
    /// True only when the transaction is in a validated ledger (final).
    pub validated: bool,
    /// Ledger the transaction is in.
    pub ledger_index: u32,
    /// 32-byte ledger hash when `found`.
    pub ledger_hash: Bytes,
    /// Engine result code, such as `tesSUCCESS` or `tecUNFUNDED_PAYMENT`.
    pub result: String,
    /// Fee charged, in drops.
    pub fee_drops: u64,
    /// `meta.delivered_amount` in drops (0 unless the payment succeeded).
    pub delivered_drops: u64,
}

/// Raw bytes of item `key`, or `StaleEvidence` when it is absent.
pub fn get_item<'a>(ev: &'a EvidenceBundle, key: &str) -> OicResult<&'a [u8]> {
    ev.items
        .get(key)
        .map(|b| b.as_slice())
        .ok_or_else(|| OicError::stale_evidence(format!("required evidence item `{key}` is missing")))
}

fn decode<T: for<'de> Deserialize<'de>>(ev: &EvidenceBundle, key: &str, what: &str) -> OicResult<T> {
    oic_canonical_encoding::from_canonical_bytes(get_item(ev, key)?)
        .map_err(|e| OicError::stale_evidence(format!("evidence item `{key}` is not a canonical {what}: {}", e.detail)))
}

/// The `network_id` item.
pub fn get_network_id(ev: &EvidenceBundle) -> OicResult<u32> {
    let b: [u8; 4] = get_item(ev, KEY_NETWORK_ID)?.try_into().map_err(|_| OicError::stale_evidence("evidence item `network_id` must be 4 bytes"))?;
    Ok(u32::from_be_bytes(b))
}

/// The `ledger` item.
pub fn get_ledger(ev: &EvidenceBundle) -> OicResult<LedgerEvidence> {
    decode(ev, KEY_LEDGER, "LedgerEvidence")
}

/// The `account:` item for `id`.
pub fn get_account(ev: &EvidenceBundle, id: &[u8; 20]) -> OicResult<AccountEvidence> {
    decode(ev, &account_key(id), "AccountEvidence")
}

/// The `tx:` item for `hash`; checks the ledger hash length when found.
pub fn get_tx_observation(ev: &EvidenceBundle, hash: &[u8; 32]) -> OicResult<TxObservation> {
    let key = tx_key(hash);
    let obs: TxObservation = decode(ev, &key, "TxObservation")?;
    if obs.found && obs.ledger_hash.len() != 32 {
        return Err(OicError::stale_evidence(format!("evidence item `{key}` ledger_hash must be 32 bytes")));
    }
    Ok(obs)
}
