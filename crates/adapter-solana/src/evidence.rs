//! Evidence item keys and value formats understood by the Solana adapter.
//!
//! Addresses and signatures in keys are base58. Integers are little-endian.
//!
//! | key                                          | value                                                         |
//! |----------------------------------------------|---------------------------------------------------------------|
//! | `genesis_hash`                               | 32-byte genesis hash (network binding)                        |
//! | `recent_blockhash`                           | 32-byte recent blockhash the candidate must use               |
//! | `blockhash_last_valid_height`                | 8-byte LE last valid block height of `recent_blockhash`       |
//! | `blockhash_last_valid_height:<blockhash>`    | 8-byte LE last valid block height of that blockhash (invalidation) |
//! | `lamports_per_signature`                     | 8-byte LE base fee per signature                              |
//! | `lamports_per_compute_unit`                  | 8-byte LE base fee per compute unit (Singularity only; absent on Solana, which charges none) |
//! | `rent_exempt_minimum:token_account`          | 8-byte LE rent-exempt minimum for a 165-byte token account    |
//! | `cu_limit`                                   | 4-byte LE compute-unit limit (build only, optional)           |
//! | `cu_price`                                   | 8-byte LE compute-unit price in micro-lamports (build only, optional) |
//! | `alt:<table>`                                | canonical [`AddressLookupTableEvidence`]                      |
//! | `token_account:<account>`                    | canonical [`TokenAccountEvidence`]                            |
//! | `mint:<mint>`                                | canonical [`MintEvidence`] (required for every SPL transfer)  |
//! | `tx:<signature>`                             | canonical [`TxObservation`]                                   |
//! | `signed_tx:<candidate_id>:<rev>`             | signed transaction bytes for a possibly-issued candidate      |
//! | `durable_nonce_account`                      | 32-byte durable nonce account the builder uses (optional)     |
//! | `nonce_account:<account>`                    | canonical [`NonceAccountEvidence`] (every durable-nonce message) |

use crate::address::{to_base58, Pubkey};
use oic_domain_types::{Bytes, EvidenceBundle, OicError, OicResult};
use serde::{Deserialize, Serialize};

/// Key of the 32-byte genesis hash; must equal the profile's
/// `network_binding`.
pub const KEY_GENESIS_HASH: &str = "genesis_hash";
/// Key of the 32-byte blockhash the builder uses.
pub const KEY_RECENT_BLOCKHASH: &str = "recent_blockhash";
/// Key of the 8-byte LE last valid block height of `recent_blockhash`;
/// verification refuses a candidate once the evidence height is above it.
pub const KEY_BLOCKHASH_LAST_VALID_HEIGHT: &str = "blockhash_last_valid_height";
/// Key of the 8-byte LE block height of the evidence view: the number of
/// blocks produced, which falls behind the slot (`state.height`) whenever a
/// leader skips its slot. Blockhash expiry compares this, never the slot.
/// Read it with [`view_block_height`].
pub const KEY_BLOCK_HEIGHT: &str = "block_height";
/// Key of the 8-byte LE base fee per signature.
pub const KEY_LAMPORTS_PER_SIGNATURE: &str = "lamports_per_signature";
/// Optional key of the 8-byte LE base fee per compute unit used. Singularity
/// charges it on top of the signature fee; Solana does not.
pub const KEY_LAMPORTS_PER_COMPUTE_UNIT: &str = "lamports_per_compute_unit";
/// Key of the 8-byte LE rent-exempt minimum of a token account; required
/// when the message creates one.
pub const KEY_RENT_TOKEN_ACCOUNT: &str = "rent_exempt_minimum:token_account";
/// Optional key of a 4-byte LE compute-unit limit; when present the builder
/// adds `SetComputeUnitLimit`.
pub const KEY_CU_LIMIT: &str = "cu_limit";
/// Optional key of an 8-byte LE compute-unit price in micro-lamports; when
/// present the builder adds `SetComputeUnitPrice`.
pub const KEY_CU_PRICE: &str = "cu_price";

/// Key of the 32-byte durable nonce account the builder uses. Present only
/// when the wallet signs with a durable nonce; the profile must also enable
/// [`crate::FEATURE_DURABLE_NONCE`].
pub const KEY_DURABLE_NONCE_ACCOUNT: &str = "durable_nonce_account";

/// Key `nonce_account:<account base58>` of a [`NonceAccountEvidence`].
pub fn nonce_account_key(account: &Pubkey) -> String {
    format!("nonce_account:{}", to_base58(account))
}

/// A System Program nonce account as read from the chain at the evidence
/// state.
///
/// How to produce it: read the nonce account (`getAccountInfo`), check that
/// the System Program owns it and that it is initialized, and copy its
/// authority and its stored durable nonce. Insert it under
/// [`nonce_account_key`]. The adapter refuses a durable-nonce message whose
/// nonce account has no such item, whose authority is not the wallet, or
/// whose `recent_blockhash` field is not the stored value. Test:
/// `a_durable_nonce_message_that_does_not_match_its_account_is_refused`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NonceAccountEvidence {
    /// The key that may advance the nonce; must be the wallet.
    pub authority: Bytes,
    /// The durable nonce stored in the account: the value a message signs
    /// against, in place of a recent blockhash.
    pub durable_nonce: Bytes,
}

/// Read and shape-check the [`NonceAccountEvidence`] of `account`;
/// `StaleEvidence` when it is missing, not canonical, or a field is not 32
/// bytes.
pub fn get_nonce_account(ev: &EvidenceBundle, account: &Pubkey) -> OicResult<(Pubkey, [u8; 32])> {
    let key = nonce_account_key(account);
    let n: NonceAccountEvidence = canonical(ev, &key, "NonceAccountEvidence")?;
    Ok((check_32(&n.authority, &key, "authority")?, check_32(&n.durable_nonce, &key, "durable_nonce")?))
}

/// Block height of the evidence view, for comparison with a blockhash's
/// `lastValidBlockHeight`.
///
/// How to use it: a live source must put [`KEY_BLOCK_HEIGHT`] in every
/// bundle, read no later than the view (an older read is safe: it only
/// delays expiry). Without the item, only `DevelopmentSimulator` evidence
/// falls back to `state.height`, because the simulator never skips a slot;
/// any other bundle fails with `StaleEvidence`. Public clusters skip slots
/// (devnet's slot ran about 13 million ahead of its block height on
/// 2026-12-07), so comparing the slot would declare live blockhashes
/// expired.
///
/// Verify: `cargo test -p oic-adapter-solana --test adapter solana_expiry`.
pub fn view_block_height(ev: &EvidenceBundle) -> OicResult<u64> {
    match ev.items.get(KEY_BLOCK_HEIGHT) {
        Some(_) => get_u64(ev, KEY_BLOCK_HEIGHT),
        None if ev.trust_level == oic_domain_types::EvidenceTrustLevel::DevelopmentSimulator => Ok(ev.state.height),
        None => Err(OicError::stale_evidence(format!(
            "evidence has no `{KEY_BLOCK_HEIGHT}` item; a live Solana source must report the view's block height, not only its slot"
        ))),
    }
}

/// SPL token account states.
///
///
/// Uninitialized: refused as a source or destination.
pub const TOKEN_ACCOUNT_UNINITIALIZED: u8 = 0;
/// Initialized: the only state the adapter accepts.
pub const TOKEN_ACCOUNT_INITIALIZED: u8 = 1;
/// Frozen by the mint's freeze authority: refused.
pub const TOKEN_ACCOUNT_FROZEN: u8 = 2;

/// Commitment levels in increasing strength.
///
///
/// Processed: seen by one node; `observe` reports at most `Included`.
pub const COMMITMENT_PROCESSED: &str = "processed";
/// Confirmed: voted on by a supermajority.
pub const COMMITMENT_CONFIRMED: &str = "confirmed";
/// Finalized: rooted; the usual `finality_commitment` of a profile.
pub const COMMITMENT_FINALIZED: &str = "finalized";

/// Key `alt:<table base58>` of an [`AddressLookupTableEvidence`]; a v0
/// message needs one per table it uses.
pub fn alt_key(table: &Pubkey) -> String {
    format!("alt:{}", to_base58(table))
}

/// Key `token_account:<account base58>` of a [`TokenAccountEvidence`].
pub fn token_account_key(account: &Pubkey) -> String {
    format!("token_account:{}", to_base58(account))
}

/// Evidence key of a mint account, for building and reading [`MintEvidence`].
///
/// Evidence sources insert `mint_key(&mint)` with the canonical bytes of a
/// [`MintEvidence`] read at the bundle's state; the adapter reads it back
/// with [`get_mint`].
///
/// ```
/// use oic_adapter_solana::evidence::mint_key;
/// assert_eq!(mint_key(&[0u8; 32]), "mint:11111111111111111111111111111111");
/// ```
pub fn mint_key(mint: &Pubkey) -> String {
    format!("mint:{}", to_base58(mint))
}

/// Key `tx:<signature base58>` of a [`TxObservation`]; the first signature
/// is the transaction id.
pub fn tx_key(signature: &[u8; 64]) -> String {
    format!("tx:{}", to_base58(signature))
}

/// Key `signed_tx:<candidate_id>:<revision>` of the signed bytes of a
/// possibly issued candidate; `prove_invalidation` needs one per candidate.
pub fn signed_tx_key(candidate_id: &str, revision: u32) -> String {
    format!("signed_tx:{candidate_id}:{revision}")
}

/// Key `blockhash_last_valid_height:<blockhash base58>` of the last valid
/// height of an earlier candidate's blockhash; `prove_invalidation` needs it
/// for every family blockhash.
pub fn last_valid_height_key(blockhash: &[u8; 32]) -> String {
    format!("{KEY_BLOCKHASH_LAST_VALID_HEIGHT}:{}", to_base58(blockhash))
}

/// Resolved address lookup table at the evidence state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressLookupTableEvidence {
    /// Table contents in order; each entry is 32 bytes.
    pub addresses: Vec<Bytes>,
    /// `u64::MAX` while the table is active.
    pub deactivation_slot: u64,
    /// Slot the table was last extended in; bound into the decoded detail.
    pub last_extended_slot: u64,
}

/// Decoded SPL token account at the evidence state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenAccountEvidence {
    /// Mint of the account; must be the registered mint.
    pub mint: Bytes,
    /// Owner of the account; for the source, the wallet address.
    pub owner: Bytes,
    /// Token balance in base units.
    pub amount: u64,
    /// Delegate allowed to move the balance; any delegate is refused.
    pub delegate: Option<Bytes>,
    /// Close authority; refused on the source unless it is the owner.
    pub close_authority: Option<Bytes>,
    /// 0 = uninitialized, 1 = initialized, 2 = frozen.
    pub state: u8,
}

/// Mint account as read from the chain at the evidence state, so the adapter
/// checks the mint's owning program and layout against chain state rather
/// than the asset registry (RFC 0001 §10.3 "token program ownership").
///
/// How to produce it: read the mint account (`getAccountInfo`), copy the
/// account's `owner` into `owner_program` and the data length into
/// `data_len`, and decode `decimals` (byte 44), `is_initialized` (byte 45),
/// and the two `COption<Pubkey>` authorities of the 82-byte SPL Token layout.
/// Insert it under [`mint_key`]. The adapter refuses a transfer whose mint is
/// not owned by the registered token program, is not exactly 82 bytes, is not
/// initialized, or whose decimals differ from the registration. The test
/// `spl_mint_evidence_must_match_program_layout_and_decimals` in
/// `crates/adapter-solana/tests/adapter.rs` shows each refusal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintEvidence {
    /// Program that owns the mint account.
    pub owner_program: Bytes,
    /// Length of the account data in bytes (82 for an original SPL Token mint).
    pub data_len: u64,
    /// Mint decimals; must equal the registered asset's decimals.
    pub decimals: u8,
    /// Whether the mint is initialized; must be true.
    pub is_initialized: bool,
    /// Mint authority, if any.
    pub mint_authority: Option<Bytes>,
    /// Freeze authority, if any.
    pub freeze_authority: Option<Bytes>,
}

/// Signature-status observation of one transaction.
///
///
/// Insert it under [`tx_key`]. `observe` reports `Finalized` when
/// `commitment` is at least the profile's finality commitment and
/// `Included` otherwise, with `fee + account_funding` as the fee paid. Test:
/// `observe_maps_lifecycle`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxObservation {
    /// Slot the transaction landed in.
    pub slot: u64,
    /// Hash of that block.
    pub block_hash: Bytes,
    /// `processed`, `confirmed`, or `finalized`.
    pub commitment: String,
    /// Whether execution succeeded; a failed transaction still pays its fee.
    pub success: bool,
    /// Fee charged in lamports.
    pub fee: u64,
    /// Actual lamports spent creating supported token accounts. Required
    /// separately from the network fee; zero on failed execution. Together
    /// these settle the adapter's native-fee claim, which includes rent.
    pub account_funding: u64,
    /// Runtime error text when `success` is false.
    pub err: Option<String>,
}

/// Raw bytes of evidence item `key`; `StaleEvidence` when it is missing.
pub fn get_item<'a>(ev: &'a EvidenceBundle, key: &str) -> OicResult<&'a [u8]> {
    ev.items
        .get(key)
        .map(|b| b.as_slice())
        .ok_or_else(|| OicError::stale_evidence(format!("required evidence item `{key}` is missing")))
}

fn fixed<const N: usize>(ev: &EvidenceBundle, key: &str) -> OicResult<[u8; N]> {
    get_item(ev, key)?
        .try_into()
        .map_err(|_| OicError::stale_evidence(format!("evidence item `{key}` must be {N} bytes")))
}

/// Item `key` as a 4-byte LE `u32`; `StaleEvidence` when missing or not 4
/// bytes.
pub fn get_u32(ev: &EvidenceBundle, key: &str) -> OicResult<u32> {
    Ok(u32::from_le_bytes(fixed::<4>(ev, key)?))
}

/// Item `key` as an 8-byte LE `u64`; `StaleEvidence` when missing or not 8
/// bytes.
pub fn get_u64(ev: &EvidenceBundle, key: &str) -> OicResult<u64> {
    Ok(u64::from_le_bytes(fixed::<8>(ev, key)?))
}

/// Item `key` as 32 bytes; `StaleEvidence` when missing or not 32 bytes.
pub fn get_hash(ev: &EvidenceBundle, key: &str) -> OicResult<[u8; 32]> {
    fixed::<32>(ev, key)
}

fn canonical<T: serde::de::DeserializeOwned>(ev: &EvidenceBundle, key: &str, what: &str) -> OicResult<T> {
    let raw = get_item(ev, key)?;
    oic_canonical_encoding::from_canonical_bytes(raw)
        .map_err(|e| OicError::stale_evidence(format!("evidence item `{key}` is not a canonical {what}: {}", e.detail)))
}

fn check_32(b: &Bytes, key: &str, field: &str) -> OicResult<Pubkey> {
    b.as_slice()
        .try_into()
        .map_err(|_| OicError::stale_evidence(format!("evidence item `{key}` field `{field}` must be 32 bytes")))
}

/// Lookup table contents, validated: every address 32 bytes, at most 256 entries.
pub fn get_alt(ev: &EvidenceBundle, table: &Pubkey) -> OicResult<(AddressLookupTableEvidence, Vec<Pubkey>)> {
    let key = alt_key(table);
    let alt: AddressLookupTableEvidence = canonical(ev, &key, "AddressLookupTableEvidence")?;
    if alt.addresses.len() > 256 {
        return Err(OicError::stale_evidence(format!("evidence item `{key}` lists more than 256 addresses")));
    }
    let addrs = alt.addresses.iter().map(|a| check_32(a, &key, "addresses")).collect::<OicResult<Vec<_>>>()?;
    Ok((alt, addrs))
}

/// Validated token account: 32-byte mint/owner/delegate/close authority, known state.
pub fn get_token_account(ev: &EvidenceBundle, account: &Pubkey) -> OicResult<TokenAccountEvidence> {
    let key = token_account_key(account);
    let ta: TokenAccountEvidence = canonical(ev, &key, "TokenAccountEvidence")?;
    check_32(&ta.mint, &key, "mint")?;
    check_32(&ta.owner, &key, "owner")?;
    if let Some(d) = &ta.delegate {
        check_32(d, &key, "delegate")?;
    }
    if let Some(c) = &ta.close_authority {
        check_32(c, &key, "close_authority")?;
    }
    if ta.state > TOKEN_ACCOUNT_FROZEN {
        return Err(OicError::stale_evidence(format!("evidence item `{key}` has unknown token account state {}", ta.state)));
    }
    Ok(ta)
}

/// Read and shape-check the [`MintEvidence`] for `mint`.
///
/// Returns `StaleEvidence` when the item is missing or not canonical, or when
/// the owner program or an authority is not 32 bytes. Semantic checks
/// (program, layout, decimals) belong to the caller, which knows the
/// registered asset.
pub fn get_mint(ev: &EvidenceBundle, mint: &Pubkey) -> OicResult<MintEvidence> {
    let key = mint_key(mint);
    let m: MintEvidence = canonical(ev, &key, "MintEvidence")?;
    check_32(&m.owner_program, &key, "owner_program")?;
    for (field, v) in [("mint_authority", &m.mint_authority), ("freeze_authority", &m.freeze_authority)] {
        if let Some(a) = v {
            check_32(a, &key, field)?;
        }
    }
    Ok(m)
}

/// Rank of a commitment level; `None` for an unknown string.
pub fn commitment_rank(c: &str) -> Option<u8> {
    match c {
        COMMITMENT_PROCESSED => Some(0),
        COMMITMENT_CONFIRMED => Some(1),
        COMMITMENT_FINALIZED => Some(2),
        _ => None,
    }
}

/// Decode and validate the signature's transaction observation.
/// Returns `StaleEvidence` for missing or noncanonical evidence, an invalid
/// block hash or commitment, inconsistent success/error fields, or nonzero
/// account funding on failed execution.
pub fn get_tx_observation(ev: &EvidenceBundle, signature: &[u8; 64]) -> OicResult<TxObservation> {
    let key = tx_key(signature);
    let obs: TxObservation = canonical(ev, &key, "TxObservation")?;
    if obs.block_hash.len() != 32 {
        return Err(OicError::stale_evidence(format!("evidence item `{key}` block_hash must be 32 bytes")));
    }
    if commitment_rank(&obs.commitment).is_none() {
        return Err(OicError::stale_evidence(format!("evidence item `{key}` has unknown commitment `{}`", obs.commitment)));
    }
    if obs.success != obs.err.is_none() {
        return Err(OicError::stale_evidence(format!("evidence item `{key}` is inconsistent: success must hold exactly when err is absent")));
    }
    if !obs.success && obs.account_funding != 0 {
        return Err(OicError::stale_evidence("failed execution cannot create funded accounts"));
    }
    Ok(obs)
}
