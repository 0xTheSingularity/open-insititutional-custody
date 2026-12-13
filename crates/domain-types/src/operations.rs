//! Operational money-movement objects (RFC 0002 §4 deposits, §5 workflows,
//! §6 journal and reconciliation, §10 events).
//!
//! These objects are chain-neutral like everything else in this crate. The
//! three quantities RFC 0002 §6 insists on keeping apart each have one home:
//!
//! * chain holdings under a stated observation context → [`ReconciledBalance::chain_balance`]
//!   at a [`ReconciliationCheckpoint`];
//! * amount available to authorize after outstanding obligations →
//!   [`Holdings::available`], derived from the journal minus reservations;
//! * remaining policy allowance within a window → the authority's exposure
//!   view (RFC 0001 §5.3), never stored here.
//!
//! How to use it: the reconciler (`services/reconciler`) owns these
//! records. It activates [`DepositAddress`]es, turns chain effects into
//! [`ObservedMovement`]s, posts accepted ones to the hash-chained
//! [`JournalEntry`] log, signs [`ReconciliationCheckpoint`]s, opens
//! [`DepositCase`]s for exceptions, and runs [`WorkflowRecord`]s that create
//! ordinary intents. `services/reconciler/tests/money_loop.rs` exercises the
//! whole loop.

use crate::ids::*;
use crate::objects::*;
use crate::primitives::*;
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// §4 Deposit addresses
// ---------------------------------------------------------------------------

/// Whether the platform holds signing authority over an address. Watch-only
/// enrollment must never suggest the platform controls the address (§4, §9).
///
/// How to use it: set `Controlled` only when the address is derived from an
/// enrolled key; use `WatchOnly` for any other address you monitor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressCustody {
    /// Bound to a key whose shares are held by enrolled signers.
    Controlled,
    /// Monitored only; no key, no signing path, no sweeps.
    WatchOnly,
}

/// Activation state of a [`DepositAddress`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DepositAddressState {
    /// Created but activation is incomplete (C03): not shown as ready.
    Inactive,
    /// All activation steps committed; deposits are credited under the profile.
    Active,
    /// No longer accepting deposits; movements create `RetiredAddress` cases.
    Retired,
}

/// One address enrolled for inbound monitoring (§4). `supported_assets` is
/// the explicit list that may be credited; anything else is quarantined.
///
/// How to use it: create it `Inactive`, commit each step of its
/// [`AddressActivation`], and mark it `Active` only when the activation is
/// complete. The reconciler does this, refusing a step with an empty
/// commitment or actor (`InvalidRequest`) and any change to a completed
/// activation (`ResourceConflict`). See `services/reconciler/tests/money_loop.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositAddress {
    /// Identity of this address record.
    pub deposit_address_id: DepositAddressId,
    /// Institution (security root) this record belongs to.
    pub institution_id: InstitutionId,
    /// Environment (`mainnet`, `testnet`, `dev`...) this record belongs to.
    /// Keys and policies never cross environments (I8).
    pub environment_id: EnvironmentId,
    /// Vault credited by deposits.
    pub vault_id: VaultId,
    /// Present for controlled addresses; `None` for watch-only.
    pub chain_wallet_id: Option<ChainWalletId>,
    /// Enrolled chain profile that says how this network's bytes, fees, and
    /// finality are interpreted.
    pub chain_profile_id: ChainProfileId,
    /// Network identity, as committed into evidence and envelopes.
    pub network_id: NetworkId,
    /// Chain-native address bytes, as the pinned adapter defines them.
    pub address: Bytes,
    /// Adapter-defined human form of `address`, for display only; compare
    /// `address`, never this string.
    pub address_display: String,
    /// Whether the platform can sign for it.
    pub custody: AddressCustody,
    /// Assets that may be credited; anything else is quarantined.
    pub supported_assets: Vec<AssetId>,
    /// Required inbound reference (memo/tag) when the profile needs one.
    pub routing_reference: Option<String>,
    /// Activation state.
    pub state: DepositAddressState,
    /// When the record was created.
    pub created_at: UnixSeconds,
    /// When it was retired, if it was.
    pub retired_at: Option<UnixSeconds>,
}

/// The four commitments that must all exist before an address is active
/// (§4). Each step records when it was committed so a crash between steps
/// leaves a visibly inactive address (C03).
///
/// How to use it: start with [`AddressActivation::new`], set each step as it
/// commits, and show [`AddressActivation::missing_steps`] to operators.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressActivation {
    /// Address being activated.
    pub deposit_address_id: DepositAddressId,
    /// Adapter-derived address from the key's public key equals the stored
    /// address; carries the hash of the key descriptor that was checked.
    pub public_key_agreement: Option<ActivationStep>,
    /// Supported assets and the enrolled network profile are committed.
    pub asset_network_configuration: Option<ActivationStep>,
    /// Recovery metadata (key descriptor, participants, recovery profile)
    /// is committed to the recovery store.
    pub recovery_metadata: Option<ActivationStep>,
    /// The indexer has registered the address for monitoring.
    pub monitoring_registration: Option<ActivationStep>,
}

/// One committed activation step of an [`AddressActivation`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivationStep {
    /// When the step was committed.
    pub committed_at: UnixSeconds,
    /// Commitment to the object that satisfied the step (key descriptor hash,
    /// configuration hash, recovery package hash, cursor id hash).
    pub commitment: Hash32,
    /// Who committed it.
    pub actor: String,
}

impl AddressActivation {
    /// Start an activation with no steps committed. Fill each step as it
    /// commits; the address is active only when [`AddressActivation::is_complete`]
    /// (see `activation_requires_all_four_steps` in this module's tests).
    pub fn new(deposit_address_id: DepositAddressId) -> Self {
        AddressActivation {
            deposit_address_id,
            public_key_agreement: None,
            asset_network_configuration: None,
            recovery_metadata: None,
            monitoring_registration: None,
        }
    }

    /// True only when every step is committed.
    pub fn is_complete(&self) -> bool {
        self.public_key_agreement.is_some()
            && self.asset_network_configuration.is_some()
            && self.recovery_metadata.is_some()
            && self.monitoring_registration.is_some()
    }

    /// Names of the steps that are still missing, for operator display.
    pub fn missing_steps(&self) -> Vec<&'static str> {
        let mut v = Vec::new();
        if self.public_key_agreement.is_none() {
            v.push("public_key_agreement");
        }
        if self.asset_network_configuration.is_none() {
            v.push("asset_network_configuration");
        }
        if self.recovery_metadata.is_none() {
            v.push("recovery_metadata");
        }
        if self.monitoring_registration.is_none() {
            v.push("monitoring_registration");
        }
        v
    }
}

// ---------------------------------------------------------------------------
// §4 Observed movements, cursors, backfill, cases
// ---------------------------------------------------------------------------

/// Direction of an [`ObservedMovement`] relative to the monitored address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MovementDirection {
    /// Into the monitored address.
    Inbound,
    /// Out of the monitored address.
    Outbound,
}

/// How the movement was discovered; declared per transfer mechanism so an
/// operator can see which inflows are covered (§4: EVM internal native
/// movements need trace APIs, so only trace-enabled sources discover them).
///
/// A chain's `BlockSource` sets it on every effect it reports; pick the
/// variant naming the chain data the amount was read from. It encodes as its
/// snake_case name, which is part of the protocol:
///
/// ```
/// use oic_domain_types::DiscoveryMechanism::*;
/// for (m, name) in [(BitcoinUtxoOutput, "bitcoin_utxo_output"), (XrplDeliveredAmount, "xrpl_delivered_amount"),
///                   (CosmosBankEvent, "cosmos_bank_event"), (SuiBalanceChange, "sui_balance_change"),
///                   (AptosFungibleAssetEvent, "aptos_fungible_asset_event"), (AptosGasFee, "aptos_gas_fee")] {
///     assert_eq!(serde_json::to_value(m).unwrap(), name);
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoveryMechanism {
    /// EVM: included transaction `to`/`value`.
    EvmTransactionValue,
    /// EVM: ERC-20 `Transfer` log.
    EvmErc20TransferLog,
    /// EVM: native value carried by a successful internal frame, from a
    /// `debug_trace*` callTracer (CALL, CREATE, CREATE2, SELFDESTRUCT).
    EvmInternalCallValue,
    /// Solana: pre/post lamport delta of the account.
    SolanaLamportDelta,
    /// Solana: pre/post token balance delta of a token account.
    SolanaTokenBalanceDelta,
    /// Bitcoin: a transaction output paying a monitored scriptPubKey
    /// (inbound value, including change back to the wallet).
    BitcoinUtxoOutput,
    /// Bitcoin: a transaction input spending a monitored UTXO (outbound
    /// value). The fee is `sum(inputs) - sum(outputs)` of such a
    /// transaction, so it is discovered by this mechanism too.
    BitcoinUtxoSpend,
    /// XRPL: `meta.delivered_amount` of a validated Payment. RFC 0001
    /// §11.5 requires the delivered amount, never the `Amount` field, which
    /// overstates a partial payment.
    XrplDeliveredAmount,
    /// XRPL: `Balance` change of an `AccountRoot` in transaction metadata,
    /// for effects that are not a delivered payment, such as the fee a
    /// `tec` result still charges.
    XrplAccountRootDelta,
    /// Cosmos SDK: `coin_spent`/`coin_received` events of `x/bank` in a
    /// committed transaction's results, including fee deduction to the fee
    /// collector. An IBC transfer leaving the chain is an outbound bank
    /// event here; its completion on the destination chain is not.
    CosmosBankEvent,
    /// Sui: an entry of the transaction effects' `balanceChanges`
    /// (owner, coin type, signed amount), net of gas.
    SuiBalanceChange,
    /// Aptos: a fungible-asset `Deposit`/`Withdraw` event (or the legacy
    /// coin `DepositEvent`/`WithdrawEvent`) on a monitored store.
    AptosFungibleAssetEvent,
    /// Aptos: gas charged to the sender, `gas_used * gas_unit_price` from
    /// the transaction info (the `FeeStatement` event), which has no
    /// fungible-asset event of its own.
    AptosGasFee,
}

/// Whether the containing block is still on the canonical chain.
///
/// See `accepted_deposit_reorg_reversal_survives_restart_and_reinclusion` in
/// `services/reconciler/tests/money_loop.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Canonicality {
    /// On the canonical chain at `observed_state`.
    Canonical,
    /// The containing block was replaced; `at` is the head that replaced it.
    Reorged { at: StateReference },
}

/// Acceptance under the configured finality profile (§4 "display separately").
///
/// Only `Accepted` movements are credited to the journal. See
/// `unknown_token_is_quarantined_and_differences_need_unique_admin_quorum` in
/// `services/reconciler/tests/money_loop.rs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MovementAcceptance {
    /// Seen but not yet final under the profile.
    Observed,
    /// Final under the profile; eligible for a journal credit.
    Accepted,
    /// Final but not creditable (unknown asset, dust, retired address...). A case exists.
    Quarantined,
    /// Was accepted, then reorged out; the journal carries a reversal.
    Reversed,
}

/// One inbound or outbound effect on a monitored address (§4). Identity for
/// deduplication is `(network_id, tx_id, effect_index)`; repeated
/// notifications of the same effect never create another record.
///
/// How to use it: the reconciler builds these from a chain source's effects;
/// look one up by [`ObservedMovement::dedup_key`] before inserting so a
/// repeated notification updates the record instead of adding a credit. See
/// `services/reconciler/tests/bitcoin_xrpl.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedMovement {
    /// Identity: hex of the `OIC/OBSERVED_MOVEMENT/v1` hash of
    /// `(network_id, tx_id, effect_index)`.
    pub movement_id: MovementId,
    /// Enrolled chain profile that says how this network's bytes, fees, and
    /// finality are interpreted.
    pub chain_profile_id: ChainProfileId,
    /// Network identity, as committed into evidence and envelopes.
    pub network_id: NetworkId,
    /// Deposit address it touched, when one matched.
    pub deposit_address_id: Option<DepositAddressId>,
    /// Controlled wallet it touched, when one matched.
    pub chain_wallet_id: Option<ChainWalletId>,
    /// Monitored address bytes.
    pub address: Bytes,
    /// Inbound or outbound.
    pub direction: MovementDirection,
    /// Chain-native asset identity as decoded; registry lookup may fail.
    pub asset: AssetKind,
    /// Registry asset when the decoded identity is enrolled; `None` = unknown.
    pub asset_id: Option<AssetId>,
    /// Amount moved, in base units.
    pub amount_base_units: Amount,
    /// Other side's address bytes.
    pub counterparty: Bytes,
    /// Chain transaction identity as the chain presents it.
    pub tx_id: ChainTxId,
    /// Position of this effect within the transaction (log index, account index).
    pub effect_index: u32,
    /// How the movement was found.
    pub mechanism: DiscoveryMechanism,
    /// Block/slot that contained the transaction when first observed.
    pub observed_state: StateReference,
    /// Whether its block is still canonical.
    pub canonicality: Canonicality,
    /// Acceptance under the finality profile.
    pub acceptance: MovementAcceptance,
    /// Operation family when this is an outbound movement the platform issued.
    pub operation_family_id: Option<OperationFamilyId>,
    /// Sources that reported it.
    pub sources: Vec<EvidenceSourceId>,
    /// When it was first seen.
    pub observed_at: UnixSeconds,
    /// When the record last changed.
    pub updated_at: UnixSeconds,
}

impl ObservedMovement {
    /// Deduplication key (§4: repeated notifications must not create another credit).
    pub fn dedup_key(&self) -> (NetworkId, ChainTxId, u32) {
        (self.network_id.clone(), self.tx_id.clone(), self.effect_index)
    }
}

/// Durable indexer position per chain profile (§4). Survives restarts; a
/// gap between `last_scanned_height` and the head is a backfill candidate.
///
/// How to use it: the reconciler persists it after each scan and resumes
/// from it (`services/reconciler/src/lib.rs`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexCursor {
    /// Identity of this cursor.
    pub cursor_id: CursorId,
    /// Enrolled chain profile that says how this network's bytes, fees, and
    /// finality are interpreted.
    pub chain_profile_id: ChainProfileId,
    /// Network identity, as committed into evidence and envelopes.
    pub network_id: NetworkId,
    /// Last height fully scanned; `None` before the first scan.
    pub last_scanned_height: Option<u64>,
    /// Block hash at `last_scanned_height`.
    pub last_scanned_hash: Option<Bytes>,
    /// Highest height known final under the profile at last scan.
    pub finalized_height: u64,
    /// Number of addresses monitored.
    pub monitored_addresses: u64,
    /// When the cursor last advanced.
    pub updated_at: UnixSeconds,
}

/// Progress of a [`BackfillJob`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackfillState {
    /// Not started.
    Pending,
    /// Scanning; `next_height` is the next height to scan.
    Running { next_height: u64 },
    /// Done; `movements_found` movements were found.
    Complete { movements_found: u64 },
    /// Stopped for `reason`; the range stays uncertain.
    Failed { reason: String },
}

/// Scan of a height range the live cursor missed (C05). Until complete, the
/// affected range is reported as uncertain.
///
/// How to use it: queue one for a missed range; it scans once and does not
/// credit a movement twice. See
/// `missed_effect_is_detected_by_reconciliation_and_explicit_backfill_repairs_it_once`
/// and `backfill_honors_the_requested_end_height` in
/// `services/reconciler/tests/money_loop.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackfillJob {
    /// Identity of this job.
    pub job_id: BackfillJobId,
    /// Enrolled chain profile that says how this network's bytes, fees, and
    /// finality are interpreted.
    pub chain_profile_id: ChainProfileId,
    /// First height to scan.
    pub from_height: u64,
    /// Last height to scan.
    pub to_height: u64,
    /// Why the range is rescanned.
    pub reason: String,
    /// Progress.
    pub state: BackfillState,
    /// When the record was created.
    pub created_at: UnixSeconds,
    /// When the record last changed.
    pub updated_at: UnixSeconds,
}

/// Why a [`DepositCase`] was opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseKind {
    /// Asset is not in the registry.
    UnknownAsset,
    /// Amount is below the creditable minimum.
    Dust,
    /// Received on a network the address does not support.
    WrongNetwork,
    /// Required memo or tag is missing.
    MissingRoutingReference,
    /// Received at a retired address.
    RetiredAddress,
    /// Received at an address that is not yet active.
    InactiveAddress,
    /// Asset has nonstandard transfer behavior.
    NonstandardAsset,
    /// A credited movement was reorged out.
    Reorged,
    /// Journal and chain checkpoint disagree (§6, C19).
    ReconciliationDifference,
    /// Workflow stopped after its spend/attempt ceiling (§5).
    WorkflowExhausted,
    /// A wallet's native funds after active reservations do not cover a
    /// transfer's native amount and fee ceiling, so it was not signed
    /// (RFC 0002 §5, RFC 004 S15). It resolves when the same work later
    /// finds enough native funds.
    InsufficientGas,
}

/// How urgent a [`DepositCase`] is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseSeverity {
    /// Informational.
    Info,
    /// Needs attention.
    Warning,
    /// Needs immediate attention.
    Critical,
}

/// Whether a [`DepositCase`] is open or resolved.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseState {
    /// Not yet resolved.
    Open,
    /// Resolved under administrative authorization; `journal_entry_id` names
    /// the correcting entry when one was required (C19: never a silent rebalance).
    /// An `InsufficientGas` case moves no funds and resolves when its work
    /// finds enough native funds, with `resolved_by` empty.
    Resolved { resolution: String, resolved_by: Vec<CredentialId>, resolved_at: UnixSeconds, journal_entry_id: Option<JournalEntryId> },
}

/// Explicit exception for a movement or reconciliation difference (§4, §6).
///
/// How to use it: the reconciler opens one for every quarantined movement,
/// reconciliation difference, exhausted workflow, or work left unsigned for
/// lack of native fee funds (`InsufficientGas`); resolve it under
/// administrative authorization, with a correcting journal entry when one is
/// needed. See `unknown_token_is_quarantined_and_differences_need_unique_admin_quorum`
/// in `services/reconciler/tests/money_loop.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositCase {
    /// Identity of this case.
    pub case_id: CaseId,
    /// Why it was opened.
    pub kind: CaseKind,
    /// How urgent it is.
    pub severity: CaseSeverity,
    /// Enrolled chain profile that says how this network's bytes, fees, and
    /// finality are interpreted.
    pub chain_profile_id: ChainProfileId,
    /// Movement involved, if any.
    pub movement_id: Option<MovementId>,
    /// Checkpoint involved, if any.
    pub checkpoint_id: Option<CheckpointId>,
    /// Workflow involved, if any.
    pub workflow_id: Option<WorkflowId>,
    /// Wallet involved, if any.
    pub chain_wallet_id: Option<ChainWalletId>,
    /// Asset involved, if known.
    pub asset_id: Option<AssetId>,
    /// Amount involved, if known.
    pub amount_base_units: Option<Amount>,
    /// Short operator-facing reason. Never carries secrets.
    pub detail: String,
    /// Team or person responsible.
    pub owner: String,
    /// Open or resolved.
    pub state: CaseState,
    /// When it was opened.
    pub opened_at: UnixSeconds,
}

// ---------------------------------------------------------------------------
// §6 Movement journal
// ---------------------------------------------------------------------------

/// Whether a [`JournalEntry`] adds to or removes from holdings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntrySide {
    /// Increases holdings of (wallet, asset).
    Credit,
    /// Decreases holdings of (wallet, asset).
    Debit,
}

/// Which side of an internal transfer a journal entry records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InternalLeg {
    /// The wallet the funds left.
    Source,
    /// The wallet the funds reached.
    Destination,
}

/// Why an entry exists. Reservations are not entries: they have their own
/// lifecycle at the authority and are never double-counted as settled outflows.
///
/// Use [`JournalEntryKind::is_external`] to separate money entering or
/// leaving the institution from internal moves, fees, and corrections.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JournalEntryKind {
    /// Inbound movement accepted under the finality profile.
    AcceptedReceipt { movement_id: MovementId },
    /// Actual outgoing movement observed on chain for a platform operation.
    OutgoingMovement { operation_family_id: OperationFamilyId, movement_id: MovementId },
    /// Network fee actually paid, attributed to the operation that paid it.
    NetworkFee { operation_family_id: OperationFamilyId, tx_id: ChainTxId },
    /// Account funding / rent (Solana token-account creation and the like).
    AccountFunding { operation_family_id: OperationFamilyId, tx_id: ChainTxId, funded_account: Bytes },
    /// One leg of an internal wallet-to-wallet transfer; both legs link the
    /// same operation family so reporting never mistakes it for revenue or
    /// external spending.
    InternalTransfer { operation_family_id: OperationFamilyId, leg: InternalLeg, counterparty_wallet_id: ChainWalletId, movement_id: MovementId },
    /// Reversal of an earlier entry (reorg correction, C06).
    Reversal { reverses: JournalEntryId, reason: String },
    /// Externally authorized adjustment resolving a reconciliation case (C19).
    ExternalAdjustment { case_id: CaseId, authorized_by: Vec<CredentialId>, reason: String },
}

impl JournalEntryKind {
    /// Entries that represent money leaving or entering the institution,
    /// as opposed to internal moves, fees, and corrections.
    pub fn is_external(&self) -> bool {
        matches!(self, JournalEntryKind::AcceptedReceipt { .. } | JournalEntryKind::OutgoingMovement { .. })
    }
}

/// Unsigned body of an immutable per-asset journal entry (§6). Entries are
/// hash-chained per journal; `entry_hash = SHA256("OIC/JOURNAL/v1" || CanonicalEncode(body))`.
///
/// How to use it: append it after the current head with the next `sequence`
/// and the head's hash as `previous_entry_hash`. The reconciler's store
/// refuses to load a journal whose sequence, links, or hashes do not check
/// (`services/reconciler/src/store.rs`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEntryBody {
    /// Identity of this entry.
    pub entry_id: JournalEntryId,
    /// Gap-free position in the journal.
    pub sequence: u64,
    /// Hash of the previous entry; [`Hash32::ZERO`] for the first.
    pub previous_entry_hash: Hash32,
    /// When it was posted.
    pub at: UnixSeconds,
    /// Institution (security root) this record belongs to.
    pub institution_id: InstitutionId,
    /// Environment (`mainnet`, `testnet`, `dev`...) this record belongs to.
    /// Keys and policies never cross environments (I8).
    pub environment_id: EnvironmentId,
    /// Vault (risk tier and policy group) this record belongs to.
    pub vault_id: VaultId,
    /// Wallet whose holdings change.
    pub chain_wallet_id: ChainWalletId,
    /// Asset whose holdings change.
    pub asset_id: AssetId,
    /// Credit or debit.
    pub side: EntrySide,
    /// Amount, in base units.
    pub amount_base_units: Amount,
    /// Why the entry exists.
    pub kind: JournalEntryKind,
    /// Chain state the entry was posted against (for checkpoint comparison).
    pub posted_at_state: StateReference,
}

/// A journal entry with its hash. Recompute `entry_hash` from `body` before
/// trusting it; the reconciler's store does this on load
/// (`services/reconciler/src/store.rs`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEntry {
    /// The hashed entry body.
    pub body: JournalEntryBody,
    /// `SHA256("OIC/JOURNAL/v1" || CanonicalEncode(body))`.
    pub entry_hash: Hash32,
}

/// Derived holdings of one (wallet, asset) at a journal sequence.
///
/// How to use it: compute it from the journal and the authority's
/// reservations (`services/reconciler/src/lib.rs`); never store it as a
/// source of truth.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Holdings {
    /// Wallet the figures are for, when set.
    pub chain_wallet_id: Option<ChainWalletId>,
    /// Asset the figures are for, when set.
    pub asset_id: Option<AssetId>,
    /// Sum of credits minus debits of accepted entries.
    pub settled: Amount,
    /// Outstanding reservations at the authority (worst-case outflow).
    pub reserved: Amount,
    /// Movements observed but not yet accepted under the finality profile.
    pub pending_inbound: Amount,
    /// `settled - reserved`, saturating at zero.
    pub available: Amount,
    /// Journal sequence the figures were computed at.
    pub as_of_sequence: u64,
}

// ---------------------------------------------------------------------------
// §6 Reconciliation
// ---------------------------------------------------------------------------

/// One (wallet, asset) row of a [`ReconciliationCheckpointBody`]: chain
/// holdings against journal holdings.
///
/// How to use it: call [`ReconciledBalance::is_consistent`]; when false, open a
/// `ReconciliationDifference` case and repair only with an authorized
/// adjustment sized by [`ReconciledBalance::difference`]. See the tests at the
/// end of this module and `services/reconciler/tests/money_loop.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconciledBalance {
    /// Wallet reconciled.
    pub chain_wallet_id: ChainWalletId,
    /// Asset reconciled.
    pub asset_id: AssetId,
    /// Independently obtained chain holdings at the checkpoint state.
    pub chain_balance: Amount,
    /// Journal settled holdings at the checkpoint sequence; zero when the
    /// journal position is negative (see `journal_shortfall`).
    pub journal_balance: Amount,
    /// Magnitude by which journal debits exceed credits. Nonzero only when the
    /// journal position is negative, for example after eligible spends against
    /// quarantined receipts; `journal_balance` is then zero. The pair keeps the
    /// signed journal position representable without signed amounts.
    #[serde(default)]
    pub journal_shortfall: Amount,
    /// Outstanding reservations at the checkpoint.
    pub reserved: Amount,
    /// Inbound movements not yet accepted.
    pub pending_inbound: Amount,
}

impl ReconciledBalance {
    /// Signed difference `chain - (journal_balance - journal_shortfall)` as
    /// (is_negative, magnitude). A shortfall means the authorized repair is a
    /// credit of `chain + shortfall`; the magnitude saturates rather than wraps.
    pub fn difference(&self) -> (bool, Amount) {
        if !self.journal_shortfall.is_zero() {
            (
                false,
                Amount(self.chain_balance.0.saturating_add(self.journal_shortfall.0)),
            )
        } else if self.chain_balance.0 >= self.journal_balance.0 {
            (false, Amount(self.chain_balance.0 - self.journal_balance.0))
        } else {
            (true, Amount(self.journal_balance.0 - self.chain_balance.0))
        }
    }

    /// True only when there is no shortfall and chain equals journal.
    pub fn is_consistent(&self) -> bool {
        self.journal_shortfall.is_zero() && self.chain_balance == self.journal_balance
    }
}

/// Journal versus chain at a compatible checkpoint (§6, C19). Unsigned body;
/// the reconciler signs `SHA256("OIC/RECONCILIATION/v1" || CanonicalEncode(body))`.
///
/// How to use it: the reconciler reads chain balances at a final state,
/// compares them with the journal at `journal_sequence`, opens a case for each
/// inconsistent row, and signs the body. Check
/// [`ReconciliationCheckpointBody::is_consistent`]; see
/// `services/reconciler/tests/money_loop.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconciliationCheckpointBody {
    /// Identity of this checkpoint.
    pub checkpoint_id: CheckpointId,
    /// Enrolled chain profile that says how this network's bytes, fees, and
    /// finality are interpreted.
    pub chain_profile_id: ChainProfileId,
    /// Network identity, as committed into evidence and envelopes.
    pub network_id: NetworkId,
    /// Chain state the balances were read at (finalized under the profile).
    pub state: StateReference,
    /// Journal sequence the journal balances were computed at.
    pub journal_sequence: u64,
    /// Hash of the journal entry at `journal_sequence`.
    pub journal_head_hash: Hash32,
    /// One row per (wallet, asset).
    pub balances: Vec<ReconciledBalance>,
    /// Cases opened for every inconsistent balance.
    pub cases_opened: Vec<CaseId>,
    /// Sources the chain balances were read from.
    pub sources: Vec<EvidenceSourceId>,
    /// When the checkpoint was taken.
    pub at: UnixSeconds,
}

/// A signed reconciliation checkpoint. Verify `signature` with the
/// reconciler key before trusting `body`; see
/// `services/reconciler/tests/money_loop.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconciliationCheckpoint {
    /// The signed checkpoint body.
    pub body: ReconciliationCheckpointBody,
    /// Reconciler key that signed it.
    pub reconciler_key_id: KeyId,
    /// Signature over the checkpoint hash.
    pub signature: SignatureBytes,
}

impl ReconciliationCheckpointBody {
    /// True only when every balance row is consistent.
    pub fn is_consistent(&self) -> bool {
        self.balances.iter().all(ReconciledBalance::is_consistent)
    }
}

// ---------------------------------------------------------------------------
// §5 Workflows
// ---------------------------------------------------------------------------

/// Kind of automated [`WorkflowRecord`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowKind {
    /// Top up native fee balance of an approved recipient wallet from a source wallet.
    GasFunding,
    /// Consolidate a supported asset from an operating wallet to the treasury destination.
    Sweep,
    /// Bounded treasury-to-operational funding.
    TreasuryFunding,
}

/// Durable trigger identity (§5): `trigger_id` is derived from the trigger's
/// content so a replayed notification maps to the same workflow.
///
/// How to use it: derive `trigger_id` from it; the reconciler's workflow
/// controller maps a replayed trigger to the existing workflow
/// (`services/reconciler/src/workflow.rs`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowTrigger {
    /// An accepted inbound movement (one top-up per accepted movement at most).
    DepositAccepted { movement_id: MovementId },
    /// Native balance below the configured minimum at a specific checkpoint.
    BalanceBelowMinimum { chain_wallet_id: ChainWalletId, asset_id: AssetId, observed_state: StateReference },
    /// Supported-asset balance above the sweep threshold at a specific checkpoint.
    SweepThreshold { chain_wallet_id: ChainWalletId, asset_id: AssetId, observed_state: StateReference },
    /// Operator-initiated with an external reference.
    Manual { external_reference: String, requested_by: CredentialId },
}

/// Why a workflow paused instead of continuing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PauseReason {
    /// The fee would exceed the configured ceiling.
    FeeCeiling,
    /// A previous step's issuance is uncertain.
    UncertainIssuance,
    /// Evidence is too old.
    StaleEvidence,
    /// The source wallet lacks funds.
    InsufficientFunds,
    /// Policy denies the step.
    PolicyConflict,
    /// The step is waiting for approval.
    ApprovalPending,
}

/// State of a [`WorkflowRecord`]. Complete, Exhausted, and Failed are
/// terminal ([`WorkflowRecord::is_terminal`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowState {
    /// Created, not started.
    Pending,
    /// Steps in progress.
    Running,
    /// Paused for `reason`; `detail` explains.
    Paused { reason: PauseReason, detail: String },
    /// All steps settled.
    Complete,
    /// Stopped after the attempt or spend ceiling; a case exists (§5).
    Exhausted { case_id: CaseId },
    /// Stopped for `reason`.
    Failed { reason: String },
}

/// State of one [`WorkflowStep`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowStepState {
    /// Waiting for dependencies.
    Blocked,
    /// Dependencies settled; can start.
    Ready,
    /// Its intent was created.
    IntentCreated,
    /// Its operation settled.
    Settled,
    /// It failed.
    Failed,
}

/// One child intent and its ordering dependencies.
///
/// How to use it: list steps with their `depends_on` indices;
/// [`WorkflowRecord::ready_steps`] says which can start.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowStep {
    /// Position of the step within the workflow.
    pub step_index: u16,
    /// Purpose of the child intent.
    pub purpose: OperationPurpose,
    /// Wallet the funds leave from.
    pub chain_wallet_id: ChainWalletId,
    /// Registry asset this record moves or counts.
    pub asset_id: AssetId,
    /// Amount in the asset's base units (no decimals applied).
    pub amount_base_units: Amount,
    /// Registered counterparty destination.
    pub destination_id: DestinationId,
    /// Version of `destination_id`. Approval binds to this exact version; a
    /// later edit is a new version and does not apply retroactively.
    pub destination_version: u32,
    /// Steps that must settle first.
    pub depends_on: Vec<u16>,
    /// Child intent, once created.
    pub intent_id: Option<IntentId>,
    /// Operation family of the child intent, once created.
    pub operation_family_id: Option<OperationFamilyId>,
    /// Step state.
    pub state: WorkflowStepState,
    /// Attempts made for this step.
    pub attempts: u32,
    /// Last error, if any.
    pub last_error: Option<String>,
}

/// Workflow record (§5): trigger identity, child intents, dependencies,
/// retry state, spend accounting, and completion. The controller creates
/// ordinary intents and has no signing bypass.
///
/// How to use it: the controller creates it from a trigger, starts the
/// [`WorkflowRecord::ready_steps`] as ordinary intents, and stops with a case
/// when `attempts` or `total_native_spent` reaches its ceiling. See
/// `ready_steps_follow_dependencies` in this module's tests and
/// `token_without_gas_is_funded_once_through_policy_then_swept_and_both_legs_reconcile`
/// in `services/reconciler/tests/money_loop.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowRecord {
    /// Identity of this workflow.
    pub workflow_id: WorkflowId,
    /// What the workflow does.
    pub kind: WorkflowKind,
    /// Identity derived from the trigger with `OIC/WORKFLOW_TRIGGER/v1`.
    pub trigger_id: TriggerId,
    /// What started it.
    pub trigger: WorkflowTrigger,
    /// Vault the workflow moves funds for.
    pub vault_id: VaultId,
    /// Child intents in dependency order.
    pub steps: Vec<WorkflowStep>,
    /// Workflow state.
    pub state: WorkflowState,
    /// Attempts made so far.
    pub attempts: u32,
    /// Attempt ceiling; the workflow stops and opens a case when it is reached.
    pub max_attempts: u32,
    /// Native units spent on fees + funding so far by this workflow.
    pub total_native_spent: Amount,
    /// Spend ceiling; the workflow stops at it.
    pub max_native_spend: Amount,
    /// When the record was created.
    pub created_at: UnixSeconds,
    /// When the record last changed.
    pub updated_at: UnixSeconds,
}

impl WorkflowRecord {
    /// True when the workflow is Complete, Exhausted, or Failed.
    pub fn is_terminal(&self) -> bool {
        matches!(self.state, WorkflowState::Complete | WorkflowState::Exhausted { .. } | WorkflowState::Failed { .. })
    }

    /// Steps whose dependencies are all settled and which have not started.
    pub fn ready_steps(&self) -> Vec<u16> {
        self.steps
            .iter()
            .filter(|s| matches!(s.state, WorkflowStepState::Blocked | WorkflowStepState::Ready))
            .filter(|s| {
                s.depends_on
                    .iter()
                    .all(|d| self.steps.iter().any(|t| t.step_index == *d && t.state == WorkflowStepState::Settled))
            })
            .map(|s| s.step_index)
            .collect()
    }
}

/// Gas-funding configuration (§5). The recipient set is explicit; there is
/// no arbitrary spender or arbitrary fee payer.
///
/// How to use it: configure it in the reconciler; refills go through the
/// normal intent, policy, and approval path. See
/// `token_without_gas_is_funded_once_through_policy_then_swept_and_both_legs_reconcile`
/// in `services/reconciler/tests/money_loop.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GasFundingRule {
    /// Name of the rule.
    pub rule_id: String,
    /// Enrolled chain profile that says how this network's bytes, fees, and
    /// finality are interpreted.
    pub chain_profile_id: ChainProfileId,
    /// Wallet the funds leave from.
    pub source_wallet_id: ChainWalletId,
    /// Recipient wallet → registered destination (id, version) for its address.
    pub recipients: Vec<GasRecipient>,
    /// Native asset that is sent.
    pub native_asset_id: AssetId,
    /// Refill when a recipient falls below this.
    pub minimum_balance: Amount,
    /// Refill up to this.
    pub target_balance: Amount,
    /// Largest single refill.
    pub max_refill_per_operation: Amount,
    /// Largest total refill per period.
    pub max_refill_per_period: Amount,
    /// Length of the refill period.
    pub period_seconds: u64,
    /// Attempt ceiling; the workflow stops and opens a case when it is reached.
    pub max_attempts: u32,
    /// Maximum native fee the funding transaction itself may pay (C10).
    pub max_native_fee: Amount,
}

/// One wallet a [`GasFundingRule`] may refill, and the registered destination
/// version for its address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GasRecipient {
    /// Wallet to refill.
    pub chain_wallet_id: ChainWalletId,
    /// Registered counterparty destination.
    pub destination_id: DestinationId,
    /// Version of `destination_id`. Approval binds to this exact version; a
    /// later edit is a new version and does not apply retroactively.
    pub destination_version: u32,
}

/// Sweep configuration (§5): consolidate `asset_id` from `source_wallet_id`
/// to the treasury destination when the balance exceeds `threshold`.
///
/// How to use it: configure it in the reconciler; sweeps go through the
/// normal intent and policy path and trigger gas funding first when the
/// source lacks `required_native_balance`. See
/// `services/reconciler/tests/money_loop.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SweepRule {
    /// Name of the rule.
    pub rule_id: String,
    /// Enrolled chain profile that says how this network's bytes, fees, and
    /// finality are interpreted.
    pub chain_profile_id: ChainProfileId,
    /// Wallet the funds leave from.
    pub source_wallet_id: ChainWalletId,
    /// Asset to sweep.
    pub asset_id: AssetId,
    /// Treasury destination.
    pub destination_id: DestinationId,
    /// Version of `destination_id`. Approval binds to this exact version; a
    /// later edit is a new version and does not apply retroactively.
    pub destination_version: u32,
    /// Sweep when the balance exceeds this.
    pub threshold: Amount,
    /// Minimum amount worth moving (below this, wait).
    pub minimum_useful_value: Amount,
    /// Maximum native fee one transaction of this rule may pay (C10).
    pub max_native_fee: Amount,
    /// Amount of native fee balance the sweep requires before building
    /// (triggers gas funding when below).
    pub required_native_balance: Amount,
    /// Attempt ceiling; the workflow stops and opens a case when it is reached.
    pub max_attempts: u32,
}

// ---------------------------------------------------------------------------
// §10 Events and webhooks (RFC 0001 §13.4)
// ---------------------------------------------------------------------------

/// Lifecycle event body. `sequence` is institution-global and gap-free so a
/// subscriber can detect and replay missed deliveries (C18). Signature covers
/// `SHA256("OIC/WEBHOOK/v1" || CanonicalEncode(body))`.
///
/// How to use it: the API appends events and signs this body; see
/// `webhooks_deliver_signed_events_in_order_and_retry` in
/// `services/api/tests/governance.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LifecycleEventBody {
    /// Identity of this event.
    pub event_id: EventId,
    /// Institution-global, gap-free sequence.
    pub sequence: u64,
    /// Institution (security root) this record belongs to.
    pub institution_id: InstitutionId,
    /// Environment (`mainnet`, `testnet`, `dev`...) this record belongs to.
    /// Keys and policies never cross environments (I8).
    pub environment_id: EnvironmentId,
    /// When it happened.
    pub at: UnixSeconds,
    /// What happened.
    pub kind: LifecycleEventKind,
}

/// What a [`LifecycleEvent`] reports. Serializes as snake_case.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleEventKind {
    /// An operation moved from `from` to `to`.
    OperationStateChanged {
        /// Intent of the operation.
        intent_id: IntentId,
        /// Operation family.
        operation_family_id: OperationFamilyId,
        /// Candidate, once one exists.
        candidate_id: Option<CandidateId>,
        /// Candidate revision, once one exists.
        candidate_revision: Option<u32>,
        /// Previous state; `None` for the first event.
        from: Option<LifecycleState>,
        /// New state.
        to: LifecycleState,
        /// Chain transaction, once known.
        tx_id: Option<ChainTxId>,
    },
    /// A movement was observed or its acceptance changed.
    MovementObserved { movement_id: MovementId, acceptance: MovementAcceptance },
    /// A case was opened.
    CaseOpened { case_id: CaseId, kind: CaseKind },
    /// A case was resolved.
    CaseResolved { case_id: CaseId },
    /// A workflow changed state.
    WorkflowStateChanged { workflow_id: WorkflowId, state: WorkflowState },
    /// A reconciliation checkpoint was published.
    CheckpointPublished { checkpoint_id: CheckpointId, consistent: bool },
    /// A policy epoch was activated.
    PolicyActivated { policy_id: PolicyId, policy_epoch: Epoch },
    /// A destination version was activated.
    DestinationActivated { destination_id: DestinationId, version: u32 },
    /// A super wallet user's primary rotation is held until `ready_at`; the
    /// user can still cancel it.
    #[serde(rename = "user.rotation_pending")]
    UserRotationPending(UserDelayEvent),
    /// The user cancelled its held rotation.
    #[serde(rename = "user.rotation_cancelled")]
    UserRotationCancelled(UserDelayEvent),
    /// The held rotation completed after its delay.
    #[serde(rename = "user.rotation_completed")]
    UserRotationCompleted(UserDelayEvent),
    /// The backup factor requested a recovery; the primary can cancel it until `ready_at`.
    #[serde(rename = "user.backup_recovery_requested")]
    UserBackupRecoveryRequested(UserDelayEvent),
    /// The primary cancelled the backup recovery.
    #[serde(rename = "user.backup_recovery_cancelled")]
    UserBackupRecoveryCancelled(UserDelayEvent),
    /// The backup recovery completed after its delay.
    #[serde(rename = "user.backup_recovery_completed")]
    UserBackupRecoveryCompleted(UserDelayEvent),
    /// The escrow holder requested a recovery; the user can cancel it until `ready_at`.
    #[serde(rename = "user.escrow_recovery_requested")]
    UserEscrowRecoveryRequested(UserDelayEvent),
    /// The user cancelled the escrow recovery.
    #[serde(rename = "user.escrow_recovery_cancelled")]
    UserEscrowRecoveryCancelled(UserDelayEvent),
    /// The escrow recovery completed after its delay.
    #[serde(rename = "user.escrow_recovery_completed")]
    UserEscrowRecoveryCompleted(UserDelayEvent),
}

impl LifecycleEventKind {
    /// Whether this is one of the `user.*` delay events (a held rotation, a
    /// backup or an escrow recovery: requested, cancelled or completed).
    ///
    /// Use: the reconciler accepts only these from
    /// `Reconciler::record_user_delay`.
    ///
    /// Verify: `cargo test -p oic-service-api --test http_flow user_key`
    pub fn is_user_delay(&self) -> bool {
        matches!(
            self,
            LifecycleEventKind::UserRotationPending(_)
                | LifecycleEventKind::UserRotationCancelled(_)
                | LifecycleEventKind::UserRotationCompleted(_)
                | LifecycleEventKind::UserBackupRecoveryRequested(_)
                | LifecycleEventKind::UserBackupRecoveryCancelled(_)
                | LifecycleEventKind::UserBackupRecoveryCompleted(_)
                | LifecycleEventKind::UserEscrowRecoveryRequested(_)
                | LifecycleEventKind::UserEscrowRecoveryCancelled(_)
                | LifecycleEventKind::UserEscrowRecoveryCompleted(_)
        )
    }
}

/// What a `user.*` delay event says: the super wallet user, the attempt
/// number (backup and escrow recoveries; `None` for a rotation) and when the
/// delay ends (Unix seconds by the validators' clock). Not audited; never
/// use with real funds.
///
/// How to use: a wallet console polls `GET /v1/events` (or subscribes to the
/// `user.*` kinds with `POST /v1/webhooks`) and, while `ready_at` is in the
/// future after a `*_pending` or `*_requested` event, offers the user a
/// one-tap cancel (`POST /v1/users/{root}/rotations/cancel`,
/// `.../recoveries/cancel`, `.../escrow/requests/cancel`).
///
/// Verify: `cargo test -p oic-service-api --test http_flow user_key`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserDelayEvent {
    /// The user's root id.
    pub root_id: Hash32,
    /// The recovery attempt; `None` for a rotation.
    pub attempt: Option<u64>,
    /// When the delay ends.
    pub ready_at: UnixSeconds,
}

/// A signed lifecycle event for webhook delivery. Subscribers verify
/// `signature` over `SHA256("OIC/WEBHOOK/v1" || CanonicalEncode(body))` and
/// replay from their last acknowledged `sequence` when they see a gap. See
/// `services/api/tests/governance.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LifecycleEvent {
    /// The signed event body.
    pub body: LifecycleEventBody,
    /// Key that signed it.
    pub signing_key_id: KeyId,
    /// Signature over the webhook hash.
    pub signature: SignatureBytes,
}

/// A subscriber's webhook registration and delivery position. Managed by
/// `services/api` (`webhooks.rs`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookSubscription {
    /// Identity of this subscription.
    pub subscription_id: WebhookSubscriptionId,
    /// Institution (security root) this record belongs to.
    pub institution_id: InstitutionId,
    /// Delivery URL.
    pub url: String,
    /// Empty = all kinds.
    pub kinds: Vec<String>,
    /// Sequence of the last event the subscriber acknowledged.
    pub acknowledged_sequence: u64,
    /// Whether deliveries are made.
    pub active: bool,
    /// When the record was created.
    pub created_at: UnixSeconds,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(i: u16, deps: Vec<u16>, state: WorkflowStepState) -> WorkflowStep {
        WorkflowStep {
            step_index: i,
            purpose: OperationPurpose::Fees,
            chain_wallet_id: ChainWalletId::unchecked("w"),
            asset_id: AssetId::unchecked("a"),
            amount_base_units: Amount(1),
            destination_id: DestinationId::unchecked("d"),
            destination_version: 1,
            depends_on: deps,
            intent_id: None,
            operation_family_id: None,
            state,
            attempts: 0,
            last_error: None,
        }
    }

    #[test]
    fn activation_requires_all_four_steps() {
        let mut a = AddressActivation::new(DepositAddressId::unchecked("da"));
        assert!(!a.is_complete());
        assert_eq!(a.missing_steps().len(), 4);
        let s = ActivationStep { committed_at: UnixSeconds(1), commitment: Hash32::ZERO, actor: "t".into() };
        a.public_key_agreement = Some(s.clone());
        a.asset_network_configuration = Some(s.clone());
        a.recovery_metadata = Some(s.clone());
        assert_eq!(a.missing_steps(), vec!["monitoring_registration"]);
        a.monitoring_registration = Some(s);
        assert!(a.is_complete());
    }

    #[test]
    fn ready_steps_follow_dependencies() {
        let w = WorkflowRecord {
            workflow_id: WorkflowId::unchecked("wf"),
            kind: WorkflowKind::Sweep,
            trigger_id: TriggerId::unchecked("t"),
            trigger: WorkflowTrigger::Manual { external_reference: "x".into(), requested_by: CredentialId::unchecked("c") },
            vault_id: VaultId::unchecked("v"),
            steps: vec![step(0, vec![], WorkflowStepState::Settled), step(1, vec![0], WorkflowStepState::Blocked), step(2, vec![1], WorkflowStepState::Blocked)],
            state: WorkflowState::Running,
            attempts: 0,
            max_attempts: 3,
            total_native_spent: Amount::ZERO,
            max_native_spend: Amount(10),
            created_at: UnixSeconds(0),
            updated_at: UnixSeconds(0),
        };
        assert_eq!(w.ready_steps(), vec![1]);
        assert!(!w.is_terminal());
    }

    #[test]
    fn reconciled_difference_is_signed_magnitude() {
        let b = ReconciledBalance {
            chain_wallet_id: ChainWalletId::unchecked("w"),
            asset_id: AssetId::unchecked("a"),
            chain_balance: Amount(5),
            journal_balance: Amount(8),
            journal_shortfall: Amount::ZERO,
            reserved: Amount::ZERO,
            pending_inbound: Amount::ZERO,
        };
        assert_eq!(b.difference(), (true, Amount(3)));
        assert!(!b.is_consistent());
    }

    #[test]
    fn reconciled_shortfall_repairs_with_a_credit_of_chain_plus_shortfall() {
        let b = ReconciledBalance {
            chain_wallet_id: ChainWalletId::unchecked("w"),
            asset_id: AssetId::unchecked("a"),
            chain_balance: Amount(5),
            journal_balance: Amount::ZERO,
            journal_shortfall: Amount(3),
            reserved: Amount::ZERO,
            pending_inbound: Amount::ZERO,
        };
        assert_eq!(b.difference(), (false, Amount(8)));
        assert!(!b.is_consistent());
    }
}

// ---------------------------------------------------------------------------
// Approval package (RFC 0001 §4.3, RFC 0002 §8)
// ---------------------------------------------------------------------------

/// Every object an authorization envelope commits to, delivered together to
/// approvers (independent approval client), signers, and auditors. The
/// receiver never trusts the package's text: it recomputes each hash and
/// re-decodes the candidate against its own pinned adapter.
///
/// How to use it: the builder produces it; a receiver such as the
/// independent approval client recomputes every hash and checks every quorum
/// before showing or approving anything. See
/// `services/builder/tests/builder.rs` and
/// `apps/independent-approval-client/tests/approval_client.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalPackage {
    /// Must be [`ApprovalPackage::SCHEMA_VERSION`].
    pub schema_version: u16,
    /// The intent.
    pub intent: Intent,
    /// The exact candidate.
    pub candidate: Candidate,
    /// Vault record; hash must be enrolled.
    pub vault: Vault,
    /// Chain wallet record; hash must be enrolled.
    pub wallet: ChainWallet,
    /// Key descriptor; hash must be enrolled.
    pub key: KeyDescriptor,
    /// Asset record; hash must be enrolled.
    pub asset: Asset,
    /// Destination version; admin quorum must verify.
    pub destination: CounterpartyDestination,
    /// Policy bundle; admin quorum must verify.
    pub policy: PolicyBundle,
    /// Evidence the candidate was built against.
    pub evidence: EvidenceBundle,
}

impl ApprovalPackage {
    /// Current package schema version.
    /// `crates/replicated-authority/src/execution.rs` refuses a package with
    /// any other.
    pub const SCHEMA_VERSION: u16 = 1;
}
