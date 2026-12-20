//! # oic-one-time-state-ledger
//!
//! Durable ledgers for one-time cryptographic state (nonces, preprocessing)
//! implementing [`oic_crypto_provider::OneTimeStateLedger`] (RFC 0001 §6.3).
//!
//! ## What this crate guarantees
//!
//! * Every record has an immutable identity derived from
//!   `SHA-256(key_id ‖ key_epoch ‖ generation ‖ session_id ‖ counter)` (see
//!   [`record_id_for`]), is bound to exactly one signing session at
//!   allocation, and can be consumed **exactly once**, for exactly one message
//!   hash. A second consume, a consume for a different message, or a consume
//!   of a tombstoned record fails with [`ErrorCode::ResourceConflict`]; an
//!   unknown record fails with [`ErrorCode::NotFound`].
//! * [`FileLedger`] appends every mutation to a length-prefixed,
//!   checksummed log of canonical-CBOR entries and `fsync`s it **before** the
//!   call returns, so a successful `consume` is durable (A11). Replay verifies
//!   that entry sequence numbers are contiguous and that every allocation's
//!   record id recomputes from the replayed counter.
//! * [`FileLedger::open`] refuses with [`ErrorCode::RecoveryRequired`] when
//!   the replayed mutation sequence is below the caller-supplied minimum or
//!   the `<path>.hwm` high-water-mark sidecar (restored backup / snapshot
//!   rollback, A12/A13).
//! * [`FileLedger::open_fenced`] additionally keeps an [`ExternalHighWater`]
//!   mark outside the ledger's own storage: it refuses to open below that
//!   mark and advances the mark after every durable mutation, before the
//!   mutating call returns. A consumption is therefore recorded outside the
//!   rollback domain before any dependent protocol output can be released.
//!   [`FileHighWater`] keeps the mark in a file on independently configured
//!   storage; a deployment can instead keep it in the authorization-state
//!   authority (RFC 0001 §6.3), as `oic-service-local-stack` does.
//! * [`OneTimeStateLedger::tombstone_generations_before`] permanently retires
//!   every unconsumed record of older signer generations and raises a per-key
//!   generation floor: later allocations for an older generation are refused.
//! * [`OneTimeStateLedger::claim_native_nonce`] binds a native replay slot
//!   `(chain, account, nonce)` to one operation and that operation to that
//!   slot, durably (logged like any other mutation). The same operation at
//!   the same slot again is a no-op (a retry or a fee bump); a different
//!   operation at the slot, or the operation at another slot, fails with
//!   [`ErrorCode::ResourceConflict`]. Super wallet user sessions call it on
//!   both the user side and every validator before a share leaves.
//! * [`OneTimeStateLedger::claim_bound_nonce`] is the Release 0 claim
//!   (O02.08): it binds the slot, the operation **and** the verified
//!   candidate digest in one durable entry. The identical claim again is a
//!   no-op; another operation at the slot, the operation at another slot,
//!   another digest at the same slot (a fee-only change included), and a
//!   slot already claimed without a digest are refused, across restarts
//!   (decision D79). In the other direction, `claim_native_nonce` on a
//!   digest-bound slot is refused, even for the same operation: it carries
//!   no digest, so a signer sharing the ledger must claim with
//!   `claim_bound_nonce` and the same digest (decision D96).
//!   [`OneTimeStateLedger::record_bound_signature`] records the signature a
//!   session completed with, once, so recovery returns it instead of signing
//!   again; [`OneTimeStateLedger::bound_nonce`] reads both back.
//! * Entries that carry a bound claim or its signature use the log format
//!   [`LOG_FORMAT_V2`]; every other entry keeps [`LOG_FORMAT`] and its exact
//!   bytes, so a log written before this change opens unchanged. A reader
//!   from before this change refuses a log holding a `v2` entry
//!   (`RecoveryRequired`): rolling the binary back over such a log is
//!   blocked, and the recovery path is to roll forward.
//!
//! ## What it does not guarantee
//!
//! * Rollback detection is only as strong as the external mark: rolling back
//!   the log, its sidecar, *and* the external mark together is undetectable.
//!   [`FileLedger::open`] without a minimum has no external mark at all —
//!   local disk state alone does not establish freshness (§6.3) — so
//!   production callers use [`FileLedger::open_fenced`].
//! * The ledger stores record identities and consumption state only; it never
//!   stores secret nonce material.
//! * It does not take an OS-level lock on the log file; running two
//!   processes against one log is an operator error that the external
//!   signer-generation fencing (§6.3) must prevent.
//! * A torn final frame (crash during append, before `fsync` returned) is
//!   truncated on open: that mutation was never acknowledged to any caller.
//!   Any other malformed frame is treated as corruption and refuses to open.
//!
//! ## How to use it
//!
//! 1. In production, open a [`FileLedger`] with [`FileLedger::open_fenced`]
//!    and a [`FileHighWater`] (or another [`ExternalHighWater`]) kept on
//!    storage that is not restored with the log. Tests and single-process
//!    development can use [`InMemoryLedger::new`].
//! 2. Call the [`OneTimeStateLedger`] trait methods: `allocate` a record for a
//!    signing session, `consume` it once for one message hash, and
//!    `tombstone_generations_before` when a signer generation is retired.
//! 3. Treat [`ErrorCode::ResourceConflict`] as a refusal to reuse one-time
//!    state, [`ErrorCode::RecoveryRequired`] as a rollback or corruption that
//!    needs an operator, and [`ErrorCode::AuthorityUnavailable`] (fenced
//!    ledgers) as "do not release output yet".
//!
//! The examples on [`FileHighWater`] and [`FileLedger::open_fenced`] run as
//! doctests. `tests/ledger.rs` shows the shared contract (`in_memory_contract`,
//! `file_contract_and_tombstones`), crash and rollback handling
//! (`crash_restore_state_identical`, `rollback_detected_by_expected_min_and_sidecar`,
//! `torn_tail_is_truncated_and_corruption_refused`), native nonce slots
//! (`native_nonce_slot_binds_one_operation_and_survives_reopen`), and the
//! property tests `never_two_successful_consumes_*`.

use oic_canonical_encoding::{canonical_bytes, from_canonical_bytes, sha256};
use oic_crypto_provider::{BoundNonceClaim, BoundNonceRecord, NativeNonceSlot, OneTimeStateLedger, OneTimeStateRecord};
use oic_domain_types::*;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Fault-injection / durability hook, called with the operation name
/// ([`OP_ALLOCATE`], [`OP_CONSUME`], [`OP_TOMBSTONE`]) and the record as it
/// would be after the mutation, immediately before the mutation commits. An
/// error aborts the mutation with no state change.
pub type FaultHook = Box<dyn Fn(&str, &OneTimeStateRecord) -> OicResult<()> + Send + Sync>;

/// Operation name a [`FaultHook`] receives before an allocation commits.
pub const OP_ALLOCATE: &str = "allocate";
/// Operation name a [`FaultHook`] receives before a consume commits.
pub const OP_CONSUME: &str = "consume";
/// Operation name a [`FaultHook`] receives once per record a tombstone
/// retires. See `fault_hook_sees_tombstones` in `tests/ledger.rs`.
pub const OP_TOMBSTONE: &str = "tombstone";

/// Log format identifier, carried in every log entry.
pub const LOG_FORMAT: &str = "oic-one-time-state-log/v1";

/// Log format of entries that carry a digest-bound nonce claim or its
/// signature (O02.08, O02.10). Every other entry keeps [`LOG_FORMAT`].
pub const LOG_FORMAT_V2: &str = "oic-one-time-state-log/v2";

/// Record identity: lowercase hex of
/// `SHA-256(u32be(len(key_id)) ‖ key_id ‖ u64be(key_epoch) ‖ u64be(generation) ‖
/// u32be(len(session_id)) ‖ session_id ‖ u64be(counter))`.
/// Variable-length fields are length-prefixed so distinct inputs never collide
/// by concatenation.
///
/// Use it to predict or recheck the id that `allocate` returns; replay uses it
/// to refuse a log whose allocations do not recompute.
pub fn record_id_for(key_id: &KeyId, key_epoch: Epoch, generation: Epoch, session_id: &SigningSessionId, counter: u64) -> String {
    let mut buf = Vec::with_capacity(64 + key_id.as_str().len() + session_id.as_str().len());
    push_lp(&mut buf, key_id.as_str().as_bytes());
    buf.extend_from_slice(&key_epoch.0.to_be_bytes());
    buf.extend_from_slice(&generation.0.to_be_bytes());
    push_lp(&mut buf, session_id.as_str().as_bytes());
    buf.extend_from_slice(&counter.to_be_bytes());
    sha256(&buf).to_hex()
}

fn push_lp(buf: &mut Vec<u8>, b: &[u8]) {
    // Identifiers are bounded to MAX_ID_LEN bytes, so the cast cannot truncate.
    buf.extend_from_slice(&(b.len() as u32).to_be_bytes());
    buf.extend_from_slice(b);
}

// ---------------------------------------------------------------------------
// Shared state machine
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    record: OneTimeStateRecord,
    tombstoned: bool,
}

/// One durable mutation. Tombstones are logged by their parameters; replay
/// recomputes the affected set deterministically, so a log entry stays
/// bounded regardless of how many records it retires.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Mutation {
    Allocate { record: OneTimeStateRecord },
    Consume { record_id: String, message_hash: Hash32 },
    Tombstone { key_id: KeyId, generation: Epoch },
    ClaimNativeNonce { slot_id: String, operation: OperationFamilyId },
    ClaimBoundNonce { claim: BoundNonceClaim },
    RecordBoundSignature { claim: BoundNonceClaim, signature: SignatureBytes },
}

impl Mutation {
    /// The log format an entry carrying this mutation must name.
    fn format(&self) -> &'static str {
        match self {
            Mutation::ClaimBoundNonce { .. } | Mutation::RecordBoundSignature { .. } => LOG_FORMAT_V2,
            _ => LOG_FORMAT,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct LogEntry {
    format: String,
    sequence: u64,
    mutation: Mutation,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct LedgerState {
    records: BTreeMap<String, Entry>,
    /// Per-key generation floor raised by tombstoning.
    floors: BTreeMap<KeyId, Epoch>,
    /// Allocation counter (input to record ids).
    counter: u64,
    /// Number of applied mutations.
    sequence: u64,
    /// Native replay slot id → the only operation it may sign.
    nonce_claims: BTreeMap<String, OperationFamilyId>,
    /// Operation → the only native replay slot id it may sign at.
    operation_claims: BTreeMap<OperationFamilyId, String>,
    /// Native replay slot id → its digest-bound claim and completed signature.
    bound: BTreeMap<String, BoundNonceRecord>,
}

/// A planned mutation plus the records it changes (for the fault hook).
struct Plan {
    mutation: Mutation,
    affected: Vec<(&'static str, OneTimeStateRecord)>,
    output: PlanOutput,
}

enum PlanOutput {
    Record(OneTimeStateRecord),
    Unit,
    Count(u64),
}

impl LedgerState {
    fn plan_allocate(&self, key_id: &KeyId, key_epoch: Epoch, generation: Epoch, session_id: &SigningSessionId) -> OicResult<Plan> {
        if let Some(floor) = self.floors.get(key_id) {
            if generation < *floor {
                return Err(OicError::resource_conflict(format!(
                    "signer generation {generation} for key {key_id} is below the tombstoned floor {floor}; stale generation is fenced"
                )));
            }
        }
        let record_id = record_id_for(key_id, key_epoch, generation, session_id, self.counter);
        if self.records.contains_key(&record_id) {
            return Err(OicError::internal("one-time record id collision"));
        }
        let record = OneTimeStateRecord {
            record_id,
            key_id: key_id.clone(),
            key_epoch,
            signer_generation: generation,
            session_id: Some(session_id.clone()),
            bound_message_hash: None,
            consumed: false,
        };
        Ok(Plan {
            mutation: Mutation::Allocate { record: record.clone() },
            affected: vec![(OP_ALLOCATE, record.clone())],
            output: PlanOutput::Record(record),
        })
    }

    fn plan_consume(&self, record_id: &str, message_hash: Hash32) -> OicResult<Plan> {
        let entry = self
            .records
            .get(record_id)
            .ok_or_else(|| OicError::new(ErrorCode::NotFound, format!("one-time record {record_id} not found")))?;
        if entry.tombstoned {
            return Err(OicError::resource_conflict(format!("one-time record {record_id} is tombstoned and can never be used")));
        }
        if let Some(bound) = entry.record.bound_message_hash {
            if bound != message_hash {
                return Err(OicError::resource_conflict(format!("one-time record {record_id} is bound to a different message")));
            }
        }
        if entry.record.consumed {
            return Err(OicError::resource_conflict(format!("one-time record {record_id} is already consumed")));
        }
        let mut after = entry.record.clone();
        after.bound_message_hash = Some(message_hash);
        after.consumed = true;
        Ok(Plan {
            mutation: Mutation::Consume { record_id: record_id.to_string(), message_hash },
            affected: vec![(OP_CONSUME, after)],
            output: PlanOutput::Unit,
        })
    }

    fn tombstone_targets(&self, key_id: &KeyId, generation: Epoch) -> Vec<String> {
        self.records
            .iter()
            .filter(|(_, e)| !e.record.consumed && e.record.key_id == *key_id && e.record.signer_generation < generation)
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// `None` when the tombstone would change nothing (no records, floor already at or above).
    fn plan_tombstone(&self, key_id: &KeyId, generation: Epoch) -> Option<Plan> {
        let targets = self.tombstone_targets(key_id, generation);
        let floor_raises = self.floors.get(key_id).is_none_or(|f| *f < generation);
        if targets.is_empty() && !floor_raises {
            return None;
        }
        let affected = targets
            .iter()
            .map(|id| {
                let mut r = self.records[id].record.clone();
                r.consumed = true;
                (OP_TOMBSTONE, r)
            })
            .collect::<Vec<_>>();
        let count = affected.len() as u64;
        Some(Plan {
            mutation: Mutation::Tombstone { key_id: key_id.clone(), generation },
            affected,
            output: PlanOutput::Count(count),
        })
    }

    /// `None` when the slot and the operation are already bound to each
    /// other (a retry or a fee bump).
    fn plan_claim(&self, slot_id: &str, operation: &OperationFamilyId) -> OicResult<Option<Mutation>> {
        // A generic claim carries no candidate digest, so it can never match
        // a digest-bound slot (decision D96): allowing even the same
        // operation would let another signer sharing this ledger sign other
        // bytes at that nonce. Such a signer claims with
        // `claim_bound_nonce` and the same digest instead.
        if let Some(held) = self.bound.get(slot_id) {
            return Err(OicError::resource_conflict(format!(
                "native nonce slot {slot_id} is bound to operation {} and one candidate digest; a claim without that digest is refused",
                held.claim.operation
            )));
        }
        match (self.nonce_claims.get(slot_id), self.operation_claims.get(operation)) {
            (Some(bound), _) if bound != operation => Err(OicError::resource_conflict(format!(
                "native nonce slot {slot_id} is bound to operation {bound}; a different operation at the same nonce is refused"
            ))),
            (_, Some(bound)) if bound != slot_id => Err(OicError::resource_conflict(format!(
                "operation {operation} already claimed native nonce slot {bound}; one operation signs at one nonce only"
            ))),
            (Some(_), Some(_)) => Ok(None),
            (None, None) => Ok(Some(Mutation::ClaimNativeNonce { slot_id: slot_id.to_string(), operation: operation.clone() })),
            _ => Err(OicError::internal("native nonce claims are inconsistent")),
        }
    }

    /// `None` when the identical claim is already held (a retry).
    fn plan_bound_claim(&self, claim: &BoundNonceClaim) -> OicResult<Option<Mutation>> {
        let slot_id = claim.slot.slot_id();
        if let Some(held) = self.bound.get(&slot_id) {
            if held.claim == *claim {
                return Ok(None);
            }
            return Err(OicError::resource_conflict(if held.claim.operation != claim.operation {
                format!("native nonce slot {slot_id} is bound to operation {}; a different operation at the same nonce is refused", held.claim.operation)
            } else {
                format!("native nonce slot {slot_id} is bound to other candidate bytes for operation {}; changed bytes at the same nonce are refused", claim.operation)
            }));
        }
        // A slot claimed without a digest is never adopted (decision D79):
        // the generic claim allows fee bumps, so shares for other bytes at
        // that slot may already exist, and pinning a digest later proves
        // nothing.
        if let Some(bound) = self.nonce_claims.get(&slot_id) {
            return Err(OicError::resource_conflict(format!(
                "native nonce slot {slot_id} is claimed for operation {bound} without a candidate digest; a digest-bound claim cannot adopt it"
            )));
        }
        if let Some(bound) = self.operation_claims.get(&claim.operation) {
            return Err(OicError::resource_conflict(format!(
                "operation {} already claimed native nonce slot {bound}; one operation signs at one nonce only",
                claim.operation
            )));
        }
        Ok(Some(Mutation::ClaimBoundNonce { claim: claim.clone() }))
    }

    /// `None` when the same signature is already recorded.
    fn plan_bound_signature(&self, claim: &BoundNonceClaim, signature: &SignatureBytes) -> OicResult<Option<Mutation>> {
        let slot_id = claim.slot.slot_id();
        let held = self.bound.get(&slot_id).ok_or_else(|| OicError::new(ErrorCode::NotFound, format!("no digest-bound claim at native nonce slot {slot_id}")))?;
        if held.claim != *claim {
            return Err(OicError::resource_conflict(format!("native nonce slot {slot_id} is bound to another claim; its signature cannot be recorded")));
        }
        match &held.signature {
            Some(s) if s == signature => Ok(None),
            Some(_) => Err(OicError::resource_conflict(format!("native nonce slot {slot_id} already completed with another signature"))),
            None => Ok(Some(Mutation::RecordBoundSignature { claim: claim.clone(), signature: signature.clone() })),
        }
    }

    /// Apply a mutation, re-validating it. Used both for live commits (after
    /// planning) and log replay.
    fn apply(&mut self, m: &Mutation) -> OicResult<()> {
        match m {
            Mutation::Allocate { record } => {
                let session = record.session_id.as_ref().ok_or_else(|| OicError::internal("allocation without session"))?;
                let plan = self.plan_allocate(&record.key_id, record.key_epoch, record.signer_generation, session)?;
                match plan.output {
                    PlanOutput::Record(expected) if expected == *record => {}
                    _ => return Err(OicError::internal("allocation record does not match recomputed identity")),
                }
                self.records.insert(record.record_id.clone(), Entry { record: record.clone(), tombstoned: false });
                self.counter += 1;
            }
            Mutation::Consume { record_id, message_hash } => {
                self.plan_consume(record_id, *message_hash)?;
                let e = self.records.get_mut(record_id).ok_or_else(|| OicError::internal("record vanished"))?;
                e.record.bound_message_hash = Some(*message_hash);
                e.record.consumed = true;
            }
            Mutation::Tombstone { key_id, generation } => {
                for id in self.tombstone_targets(key_id, *generation) {
                    let e = self.records.get_mut(&id).ok_or_else(|| OicError::internal("record vanished"))?;
                    e.record.consumed = true;
                    e.tombstoned = true;
                }
                let floor = self.floors.entry(key_id.clone()).or_default();
                if *floor < *generation {
                    *floor = *generation;
                }
            }
            Mutation::ClaimNativeNonce { slot_id, operation } => {
                if self.plan_claim(slot_id, operation)?.is_none() {
                    return Err(OicError::internal("native nonce claim repeats an existing binding"));
                }
                self.nonce_claims.insert(slot_id.clone(), operation.clone());
                self.operation_claims.insert(operation.clone(), slot_id.clone());
            }
            Mutation::ClaimBoundNonce { claim } => {
                if self.plan_bound_claim(claim)?.is_none() {
                    return Err(OicError::internal("digest-bound claim repeats an existing binding"));
                }
                let slot_id = claim.slot.slot_id();
                self.nonce_claims.insert(slot_id.clone(), claim.operation.clone());
                self.operation_claims.insert(claim.operation.clone(), slot_id.clone());
                self.bound.insert(slot_id, BoundNonceRecord { claim: claim.clone(), signature: None });
            }
            Mutation::RecordBoundSignature { claim, signature } => {
                if self.plan_bound_signature(claim, signature)?.is_none() {
                    return Err(OicError::internal("bound signature repeats an existing record"));
                }
                let held = self.bound.get_mut(&claim.slot.slot_id()).ok_or_else(|| OicError::internal("bound claim vanished"))?;
                held.signature = Some(signature.clone());
            }
        }
        self.sequence += 1;
        Ok(())
    }

    fn get(&self, record_id: &str) -> Option<OneTimeStateRecord> {
        self.records.get(record_id).map(|e| e.record.clone())
    }

    fn is_tombstoned(&self, record_id: &str) -> OicResult<bool> {
        self.records
            .get(record_id)
            .map(|e| e.tombstoned)
            .ok_or_else(|| OicError::new(ErrorCode::NotFound, format!("one-time record {record_id} not found")))
    }

    fn snapshot(&self) -> Vec<OneTimeStateRecord> {
        self.records.values().map(|e| e.record.clone()).collect()
    }
}

fn output_record(p: PlanOutput) -> OicResult<OneTimeStateRecord> {
    match p {
        PlanOutput::Record(r) => Ok(r),
        _ => Err(OicError::internal("unexpected plan output")),
    }
}

fn output_count(p: PlanOutput) -> u64 {
    match p {
        PlanOutput::Count(c) => c,
        _ => 0,
    }
}

// ---------------------------------------------------------------------------
// In-memory ledger
// ---------------------------------------------------------------------------

/// In-memory ledger for tests and single-process development. Not durable
/// across process restarts. Optionally runs a [`FaultHook`] immediately
/// before each mutation commits.
///
/// Create one with [`InMemoryLedger::new`] and use it through the
/// [`OneTimeStateLedger`] trait. See `in_memory_contract`,
/// `in_memory_tombstones`, and `fault_hook_aborts_before_commit` in
/// `tests/ledger.rs`.
#[derive(Default)]
pub struct InMemoryLedger {
    state: Mutex<LedgerState>,
    hook: Option<FaultHook>,
}

impl InMemoryLedger {
    /// An empty ledger with no fault hook. Never fails.
    pub fn new() -> Self {
        Self::default()
    }

    /// Install a hook invoked just before a mutation commits; an error from
    /// the hook aborts the mutation (simulates a crash before the write).
    pub fn with_fault_hook(mut self, hook: FaultHook) -> Self {
        self.hook = Some(hook);
        self
    }

    /// Number of committed mutations.
    pub fn sequence(&self) -> u64 {
        self.state.lock().sequence
    }

    /// All records, ordered by record id.
    pub fn snapshot(&self) -> Vec<OneTimeStateRecord> {
        self.state.lock().snapshot()
    }

    /// Whether a record was retired by tombstoning (`NotFound` if unknown).
    pub fn is_tombstoned(&self, record_id: &str) -> OicResult<bool> {
        self.state.lock().is_tombstoned(record_id)
    }

    fn commit(&self, state: &mut LedgerState, plan: &Plan) -> OicResult<()> {
        if let Some(hook) = &self.hook {
            for (op, rec) in &plan.affected {
                hook(op, rec)?;
            }
        }
        state.apply(&plan.mutation)
    }
}

impl OneTimeStateLedger for InMemoryLedger {
    fn allocate(&self, key_id: &KeyId, key_epoch: Epoch, generation: Epoch, session_id: &SigningSessionId) -> OicResult<OneTimeStateRecord> {
        let mut st = self.state.lock();
        let plan = st.plan_allocate(key_id, key_epoch, generation, session_id)?;
        self.commit(&mut st, &plan)?;
        output_record(plan.output)
    }

    fn consume(&self, record_id: &str, message_hash: Hash32) -> OicResult<()> {
        let mut st = self.state.lock();
        let plan = st.plan_consume(record_id, message_hash)?;
        self.commit(&mut st, &plan)
    }

    fn get(&self, record_id: &str) -> OicResult<Option<OneTimeStateRecord>> {
        Ok(self.state.lock().get(record_id))
    }

    fn tombstone_generations_before(&self, key_id: &KeyId, generation: Epoch) -> OicResult<u64> {
        let mut st = self.state.lock();
        match st.plan_tombstone(key_id, generation) {
            None => Ok(0),
            Some(plan) => {
                self.commit(&mut st, &plan)?;
                Ok(output_count(plan.output))
            }
        }
    }

    /// See [`OneTimeStateLedger::claim_native_nonce`]. The fault hook is not
    /// called: a claim changes no one-time record.
    fn claim_native_nonce(&self, slot: &NativeNonceSlot, operation: &OperationFamilyId) -> OicResult<()> {
        let mut st = self.state.lock();
        match st.plan_claim(&slot.slot_id(), operation)? {
            None => Ok(()),
            Some(m) => st.apply(&m),
        }
    }

    /// See [`OneTimeStateLedger::claim_bound_nonce`]. The fault hook is not
    /// called, as for `claim_native_nonce`.
    fn claim_bound_nonce(&self, claim: &BoundNonceClaim) -> OicResult<()> {
        let mut st = self.state.lock();
        match st.plan_bound_claim(claim)? {
            None => Ok(()),
            Some(m) => st.apply(&m),
        }
    }

    fn bound_nonce(&self, slot: &NativeNonceSlot) -> OicResult<Option<BoundNonceRecord>> {
        Ok(self.state.lock().bound.get(&slot.slot_id()).cloned())
    }

    fn record_bound_signature(&self, claim: &BoundNonceClaim, signature: &SignatureBytes) -> OicResult<()> {
        let mut st = self.state.lock();
        match st.plan_bound_signature(claim, signature)? {
            None => Ok(()),
            Some(m) => st.apply(&m),
        }
    }
}

// ---------------------------------------------------------------------------
// File ledger
// ---------------------------------------------------------------------------

/// Bytes of the SHA-256 checksum trailing every frame.
const CHECKSUM_LEN: usize = 32;
/// Upper bound on one frame's payload (canonical decoder limit).
const MAX_FRAME_LEN: usize = 4 * 1024 * 1024;

fn unavailable(detail: impl std::fmt::Display) -> OicError {
    OicError::new(ErrorCode::AuthorityUnavailable, format!("one-time ledger: {detail}"))
}

fn recovery(detail: impl Into<String>) -> OicError {
    OicError::new(ErrorCode::RecoveryRequired, detail)
}

struct FileInner {
    state: LedgerState,
    file: fs::File,
    /// Length of the durable, well-formed log prefix.
    len: u64,
    /// Set when a failed append could not be rolled back; every later call fails.
    poisoned: bool,
}

/// Durable append-only ledger.
///
/// Log format: a sequence of frames `u32be(len) ‖ payload ‖ SHA-256(payload)`
/// where `payload` is the canonical CBOR of
/// `{format: "oic-one-time-state-log/v1", sequence, mutation}` and sequences
/// are contiguous from 1. Every mutation is appended and `fsync`ed before the
/// call returns; then the `<path>.hwm` sidecar is atomically advanced.
///
/// Open it with [`FileLedger::open_fenced`] in production, or
/// [`FileLedger::open`] in tests, and use it through the
/// [`OneTimeStateLedger`] trait. It is `Send + Sync`; see
/// `file_ledger_is_shareable_across_threads` in `tests/ledger.rs`.
pub struct FileLedger {
    path: PathBuf,
    inner: Mutex<FileInner>,
    witness: Option<Arc<dyn ExternalHighWater>>,
}

/// A high-water mark for one ledger, stored outside that ledger's storage
/// and rollback domain (RFC 0001 §6.3: local disk alone does not establish
/// freshness).
///
/// Pass one to [`FileLedger::open_fenced`]. Implementations must make
/// `advance` durable before returning and must never lower the mark: a
/// lower `sequence` is a no-op, not an error. Two implementations exist:
/// [`FileHighWater`] (a file on separately configured storage) and the
/// authority-backed mark in `oic-service-local-stack`
/// (`Authority::advance_ledger_mark`).
pub trait ExternalHighWater: Send + Sync {
    /// The highest sequence ever advanced to; `0` when none was recorded.
    fn load(&self) -> OicResult<u64>;
    /// Durably raise the mark to at least `sequence`.
    fn advance(&self, sequence: u64) -> OicResult<()>;
}

/// [`ExternalHighWater`] kept in one file, written atomically.
///
/// Put the file on storage that is not snapshotted or restored with the
/// ledger (another volume or host); in the same directory it is no
/// stronger than the built-in `<path>.hwm` sidecar. `oic-node provision`
/// places it under `<out>/ledger-witness/`, outside every node directory.
///
/// ```
/// use oic_one_time_state_ledger::{ExternalHighWater, FileHighWater};
/// let dir = tempfile::tempdir().unwrap();
/// let mark = FileHighWater::new(dir.path().join("signer-1.hwm"));
/// assert_eq!(mark.load().unwrap(), 0);
/// mark.advance(5).unwrap();
/// mark.advance(3).unwrap(); // never lowers
/// assert_eq!(mark.load().unwrap(), 5);
/// ```
pub struct FileHighWater {
    path: PathBuf,
    lock: Mutex<()>,
}

impl FileHighWater {
    /// Use (or later create) the mark file at `path`. Nothing is read or
    /// written until the first call.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        FileHighWater { path: path.into(), lock: Mutex::new(()) }
    }
}

impl ExternalHighWater for FileHighWater {
    fn load(&self) -> OicResult<u64> {
        match fs::read_to_string(&self.path) {
            Ok(s) => s.trim().parse::<u64>().map_err(|_| recovery("external one-time ledger high-water mark is corrupt")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
            Err(e) => Err(unavailable(e)),
        }
    }

    fn advance(&self, sequence: u64) -> OicResult<()> {
        let _held = self.lock.lock();
        if self.load()? >= sequence {
            return Ok(());
        }
        write_atomic(&self.path, sequence.to_string().as_bytes())
    }
}

/// The retired-epoch floor of threshold keys: per key, the newest key epoch
/// a provider instance installed, kept on storage outside its share store
/// (RFC 0001 §6.1, §7.4; A33).
///
/// A refresh retires the old share epoch. Providers refuse a retired epoch
/// in memory; with a floor (`with_epoch_floor` on the FROST and cggmp24
/// providers) they also check and raise this durable record, so a fresh
/// process restored from an old backup refuses the retired share too.
/// Implementations must make `advance` durable before returning and must
/// never lower the floor: a lower epoch is a no-op, not an error.
pub trait KeyEpochFloor: Send + Sync {
    /// The newest epoch recorded for `key_id`; `Epoch(0)` when none was.
    fn load(&self, key_id: &KeyId) -> OicResult<Epoch>;
    /// Durably raise `key_id`'s floor to at least `epoch`.
    fn advance(&self, key_id: &KeyId, epoch: Epoch) -> OicResult<()>;
    /// Raise `key_id`'s floor to `epoch` as [`Self::advance`] does, but
    /// refuse (`ResourceConflict`) when it is already above `epoch`, as one
    /// step: an install checked against the floor cannot pass after another
    /// instance raised it. Implementations shared between instances must
    /// override this to hold their lock across the check and the write.
    /// Refuses (`InvalidRequest`) epoch 0, which `load` cannot tell from no
    /// floor: key epochs start at 1.
    fn raise_to(&self, key_id: &KeyId, epoch: Epoch) -> OicResult<()> {
        refuse_epoch_zero(key_id, epoch)?;
        refuse_below(key_id, epoch, self.load(key_id)?)?;
        self.advance(key_id, epoch)
    }
    /// Record `epoch` as the first floor of a fresh key: refuse
    /// (`ResourceConflict`) when `key_id` already has a floor, as one step,
    /// so two instances cannot both create a key under one key ID.
    /// Implementations shared between instances must override this to hold
    /// their lock across the check and the write. Refuses (`InvalidRequest`)
    /// epoch 0, as [`Self::raise_to`] does.
    fn claim(&self, key_id: &KeyId, epoch: Epoch) -> OicResult<()> {
        refuse_epoch_zero(key_id, epoch)?;
        refuse_taken(key_id, self.load(key_id)?)?;
        self.advance(key_id, epoch)
    }
}

/// An epoch-0 floor would read as no floor, so a share at epoch 0 could
/// be replaced by a fresh key under its ID: a durable floor takes none.
fn refuse_epoch_zero(key_id: &KeyId, epoch: Epoch) -> OicResult<()> {
    if epoch == Epoch(0) {
        return Err(OicError::invalid_request(format!("key {key_id} epoch 0 has no durable floor; key epochs start at 1")));
    }
    Ok(())
}

fn refuse_taken(key_id: &KeyId, floor: Epoch) -> OicResult<()> {
    if floor > Epoch(0) {
        return Err(OicError::resource_conflict(format!("key {key_id} already has durable floor {}; a new key needs a new key ID", floor.0)));
    }
    Ok(())
}

/// What [`FileKeyEpochFloor`] checks before it writes the floor.
#[derive(Clone, Copy)]
enum FloorCheck {
    None,
    NotBelow,
    Unclaimed,
}

fn refuse_below(key_id: &KeyId, epoch: Epoch, floor: Epoch) -> OicResult<()> {
    if epoch < floor {
        return Err(OicError::resource_conflict(format!("key {key_id} epoch {} is retired on this instance (durable floor {})", epoch.0, floor.0)));
    }
    Ok(())
}

/// [`KeyEpochFloor`] kept as one [`FileHighWater`] file per key in a
/// directory: `<dir>/<hex SHA-256 of key_id>.epoch`, written atomically.
///
/// Put the directory beside the ledger's external mark, outside the node
/// directory and its backups, for the same reason as [`FileHighWater`]:
/// in the same directory as the shares it is restored with them.
/// `oic-node provision` places it under `<out>/ledger-witness/`.
///
/// ```
/// use oic_domain_types::{Epoch, KeyId};
/// use oic_one_time_state_ledger::{FileKeyEpochFloor, KeyEpochFloor};
/// let dir = tempfile::tempdir().unwrap();
/// let floor = FileKeyEpochFloor::new(dir.path().join("floors"));
/// let key = KeyId::unchecked("key-sol");
/// assert_eq!(floor.load(&key).unwrap(), Epoch(0));
/// floor.advance(&key, Epoch(2)).unwrap();
/// floor.advance(&key, Epoch(1)).unwrap(); // never lowers
/// assert_eq!(FileKeyEpochFloor::new(dir.path().join("floors")).load(&key).unwrap(), Epoch(2));
/// ```
pub struct FileKeyEpochFloor {
    dir: PathBuf,
    /// Serializes `advance` within this instance; the `.lock` file in the
    /// directory serializes it across instances and processes.
    lock: Mutex<()>,
}

impl FileKeyEpochFloor {
    /// Use (or later create, mode 0700) the floor directory `dir`.
    ///
    /// Contract: `dir`'s parent is a durable directory that provisioning
    /// created and synced before any instance runs (`oic-node` keeps the
    /// floor beside the ledger witness, in the witness file's directory).
    /// Advances sync up to that parent and never open ancestors above it.
    /// A missing parent (`AuthorityUnavailable`) and a parent that is
    /// itself a floor directory (`InvalidRequest`) are refused.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        FileKeyEpochFloor { dir: dir.into(), lock: Mutex::new(()) }
    }

    /// Create `dir` (mode 0700) with its `.anchor` file naming its parent,
    /// the directory that holds the new entry. The parent must already
    /// exist (`AuthorityUnavailable` otherwise): this never creates one,
    /// because another instance could take a parent it had not yet synced
    /// for durable. The directory is assembled under a temporary name and
    /// renamed into place, so whenever `dir` exists its `.anchor` does too.
    fn create(&self) -> OicResult<()> {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        let anchor = self.dir.parent().unwrap_or(Path::new("")).to_path_buf();
        let parent = as_dir(&anchor).to_path_buf();
        if !parent.is_dir() {
            return Err(unavailable(format!("floor directory parent {} does not exist; create it (it holds the ledger witness)", parent.display())));
        }
        // Another floor directory is not a durable anchor: its creator may
        // not yet have synced its own entry. Every floor directory appears
        // with its `.anchor` already inside, so a nested one is refused.
        if parent.join(".anchor").exists() {
            return Err(OicError::invalid_request(format!("floor directory parent {} is itself a floor directory", parent.display())));
        }
        let name = self.dir.file_name().ok_or_else(|| OicError::invalid_request("floor directory has no name"))?;
        // A staging name of its own per attempt (process id and a counter):
        // `create_new`-style `mkdir` fails rather than reuse a directory, and
        // this never removes a staging directory another attempt may own.
        static ATTEMPT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let mut temp = name.to_os_string();
        temp.push(format!(".creating-{}-{}", std::process::id(), ATTEMPT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
        let staging = parent.join(temp);
        fs::DirBuilder::new().mode(0o700).create(&staging).map_err(unavailable)?;
        let staged = (|| -> std::io::Result<()> {
            let mut file = fs::OpenOptions::new().create_new(true).write(true).mode(0o600).open(staging.join(".anchor"))?;
            file.write_all(anchor.as_os_str().as_bytes())?;
            file.sync_all()?;
            fs::File::open(&staging)?.sync_all()
        })();
        if let Err(e) = staged {
            let _ = fs::remove_dir_all(&staging);
            return Err(unavailable(e));
        }
        match fs::rename(&staging, &self.dir) {
            Ok(()) => Ok(()),
            // Another instance created it first (with its `.anchor`, so the
            // rename onto a non-empty directory failed): use theirs.
            Err(_) if self.dir.join(".anchor").exists() => fs::remove_dir_all(&staging).map_err(unavailable),
            Err(e) => {
                let _ = fs::remove_dir_all(&staging);
                Err(unavailable(e))
            }
        }
    }

    /// The ancestor up to which an advance syncs: the one `.anchor` names,
    /// or `dir` itself for a directory made by other means (an operator,
    /// or an earlier release that synced every ancestor before any floor).
    fn anchor(&self) -> OicResult<PathBuf> {
        use std::os::unix::ffi::OsStrExt;
        match fs::read(self.dir.join(".anchor")) {
            Ok(bytes) => Ok(PathBuf::from(std::ffi::OsStr::from_bytes(&bytes))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(self.dir.clone()),
            Err(e) => Err(unavailable(e)),
        }
    }

    fn mark(&self, key_id: &KeyId) -> FileHighWater {
        FileHighWater::new(self.dir.join(format!("{}.epoch", sha256(key_id.as_str().as_bytes()).to_hex())))
    }
}

impl KeyEpochFloor for FileKeyEpochFloor {
    fn load(&self, key_id: &KeyId) -> OicResult<Epoch> {
        self.mark(key_id).load().map(Epoch)
    }

    fn advance(&self, key_id: &KeyId, epoch: Epoch) -> OicResult<()> {
        self.locked(key_id, epoch, FloorCheck::None)
    }

    fn raise_to(&self, key_id: &KeyId, epoch: Epoch) -> OicResult<()> {
        self.locked(key_id, epoch, FloorCheck::NotBelow)
    }

    fn claim(&self, key_id: &KeyId, epoch: Epoch) -> OicResult<()> {
        self.locked(key_id, epoch, FloorCheck::Unclaimed)
    }
}

impl FileKeyEpochFloor {
    /// Raise the floor of `key_id` to `epoch` under both locks, after
    /// `check` against the floor read under them.
    fn locked(&self, key_id: &KeyId, epoch: Epoch, check: FloorCheck) -> OicResult<()> {
        use std::os::unix::fs::OpenOptionsExt;
        if !matches!(check, FloorCheck::None) {
            refuse_epoch_zero(key_id, epoch)?;
        }
        let _held = self.lock.lock();
        if !self.dir.exists() {
            self.create()?;
        }
        // Other instances, in this or another process, may use the same
        // directory: an exclusive lock on its lock file covers the whole
        // read, compare and write, so no advance can lower the floor.
        let lock = fs::OpenOptions::new().create(true).truncate(false).write(true).mode(0o600).open(self.dir.join(".lock")).map_err(unavailable)?;
        lock.lock().map_err(unavailable)?;
        // Persist every directory entry created on the way to the floor
        // (the directories from `dir` up to the pre-existing anchor, which
        // holds the first new entry), or a crash could lose one and with it
        // the refusal of retired shares. The anchor is recorded in `dir`, so
        // any later instance syncs the same chain: synced on every advance,
        // not only after creating them, a retry after a failed sync syncs
        // again; advances are rare. Ancestors above the anchor are never
        // opened, so they need not be readable.
        let anchor = self.anchor()?;
        for dir in self.dir.ancestors() {
            fs::File::open(as_dir(dir)).and_then(|f| f.sync_all()).map_err(unavailable)?;
            if dir == anchor {
                break;
            }
        }
        let mark = self.mark(key_id);
        match check {
            FloorCheck::None => {}
            FloorCheck::NotBelow => refuse_below(key_id, epoch, Epoch(mark.load()?))?,
            FloorCheck::Unclaimed => refuse_taken(key_id, Epoch(mark.load()?))?,
        }
        mark.advance(epoch.0)
    }
}

/// `path`, or the current directory for the empty path a relative path's
/// last ancestor is.
fn as_dir(path: &Path) -> &Path {
    if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    }
}

impl FileLedger {
    /// Open (or create) the log at `path` and replay it. Fails with
    /// `RecoveryRequired` if the log is corrupt, or if the replayed mutation
    /// sequence is below `expected_min_sequence` or the high-water-mark
    /// sidecar (rollback / restored backup).
    pub fn open(path: impl AsRef<Path>, expected_min_sequence: Option<u64>) -> OicResult<Self> {
        Self::open_inner(path.as_ref(), expected_min_sequence, None)
    }

    /// Open (or create) the log at `path`, fenced by an external high-water
    /// mark kept outside the log's storage. Production callers use this.
    ///
    /// Steps: read `witness`; replay the log; refuse with
    /// `RecoveryRequired` if the replayed sequence is below the mark or the
    /// local sidecar (the log was rolled back, restored from a backup, or
    /// replaced). If the log is ahead of the mark (a crash after a durable
    /// append, before the mark advanced), the mark is advanced now. After
    /// that, every allocate, consume, and tombstone advances the mark before
    /// returning; if the mark cannot be advanced the call fails with
    /// `AuthorityUnavailable` and the caller must not release output that
    /// depends on it (the mutation itself is durable and the next successful
    /// call covers it). A brand-new log against a fresh mark opens at 0.
    ///
    /// ```
    /// use oic_crypto_provider::OneTimeStateLedger;
    /// use oic_domain_types::*;
    /// use oic_one_time_state_ledger::{ExternalHighWater, FileHighWater, FileLedger};
    /// use std::sync::Arc;
    /// let disk = tempfile::tempdir().unwrap();
    /// let elsewhere = tempfile::tempdir().unwrap();
    /// let mark = Arc::new(FileHighWater::new(elsewhere.path().join("mark")));
    /// let log = disk.path().join("ledger");
    /// let ledger = FileLedger::open_fenced(&log, mark.clone()).unwrap();
    /// ledger.allocate(&KeyId::unchecked("k"), Epoch(1), Epoch(1), &SigningSessionId::unchecked("s")).unwrap();
    /// assert_eq!(mark.load().unwrap(), 1);
    /// drop(ledger);
    /// // A whole-disk restore of `disk` cannot bring the log below the mark:
    /// std::fs::remove_file(&log).unwrap();
    /// let err = FileLedger::open_fenced(&log, mark).err().unwrap();
    /// assert_eq!(err.code, ErrorCode::RecoveryRequired);
    /// ```
    /// Tests: `fenced_ledger_*` in `tests/ledger.rs`.
    pub fn open_fenced(path: impl AsRef<Path>, witness: Arc<dyn ExternalHighWater>) -> OicResult<Self> {
        let floor = witness.load()?;
        let ledger = Self::open_inner(path.as_ref(), Some(floor), Some(witness.clone()))?;
        let sequence = ledger.sequence();
        if sequence > floor {
            witness.advance(sequence)?;
        }
        Ok(ledger)
    }

    fn open_inner(path: &Path, expected_min_sequence: Option<u64>, witness: Option<Arc<dyn ExternalHighWater>>) -> OicResult<Self> {
        let path = path.to_path_buf();
        let existed = path.exists();
        let mut file = fs::OpenOptions::new().read(true).append(true).create(true).open(&path).map_err(unavailable)?;
        if !existed {
            file.sync_all().map_err(unavailable)?;
            sync_dir(&path)?;
        }
        let mut bytes = Vec::new();
        file.seek(SeekFrom::Start(0)).map_err(unavailable)?;
        file.read_to_end(&mut bytes).map_err(unavailable)?;

        let (state, good_len) = replay(&bytes)?;
        let hwm = read_hwm(&path)?;
        let floor = hwm.max(expected_min_sequence.unwrap_or(0));
        if state.sequence < floor {
            return Err(recovery(format!(
                "one-time ledger sequence {} is older than highest seen {floor}: possible rollback or restored backup",
                state.sequence
            )));
        }
        if (good_len as usize) < bytes.len() {
            // Torn final frame: never acknowledged; drop it.
            file.set_len(good_len).map_err(unavailable)?;
            file.sync_all().map_err(unavailable)?;
        }
        Ok(FileLedger { path, inner: Mutex::new(FileInner { state, file, len: good_len, poisoned: false }), witness })
    }

    /// The log file path this ledger was opened with.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Number of durable mutations replayed or committed.
    pub fn sequence(&self) -> u64 {
        self.inner.lock().state.sequence
    }

    /// All records, ordered by record id.
    pub fn snapshot(&self) -> Vec<OneTimeStateRecord> {
        self.inner.lock().state.snapshot()
    }

    /// Whether a record was retired by tombstoning (`NotFound` if unknown).
    pub fn is_tombstoned(&self, record_id: &str) -> OicResult<bool> {
        self.inner.lock().state.is_tombstoned(record_id)
    }

    fn commit(&self, inner: &mut FileInner, mutation: &Mutation) -> OicResult<()> {
        if inner.poisoned {
            return Err(recovery("one-time ledger is poisoned after an unrecoverable write failure; reopen required"));
        }
        // Validate against a scratch copy so an invalid mutation never reaches disk.
        let mut next = inner.state.clone();
        next.apply(mutation)?;
        let entry = LogEntry { format: mutation.format().into(), sequence: next.sequence, mutation: mutation.clone() };
        let payload = canonical_bytes(&entry).map_err(unavailable)?;
        if payload.len() > MAX_FRAME_LEN {
            return Err(unavailable("log entry exceeds frame limit"));
        }
        let mut frame = Vec::with_capacity(4 + payload.len() + CHECKSUM_LEN);
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(&payload);
        frame.extend_from_slice(&sha256(&payload).0);

        let written = inner.file.write_all(&frame).and_then(|_| inner.file.sync_all());
        if let Err(e) = written {
            // Roll the log back to the last durable prefix.
            let rolled = inner.file.set_len(inner.len).and_then(|_| inner.file.sync_all());
            if rolled.is_err() {
                inner.poisoned = true;
            }
            return Err(unavailable(e));
        }
        inner.len += frame.len() as u64;
        inner.state = next;
        // The mutation is durable in the log from here on; a failing sidecar
        // write is reported but does not undo it (replay would re-apply it).
        write_atomic(&hwm_path(&self.path), inner.state.sequence.to_string().as_bytes())
            .map_err(|e| unavailable(format!("mutation durable but high-water mark not advanced: {}", e.detail)))?;
        if let Some(witness) = &self.witness {
            witness
                .advance(inner.state.sequence)
                .map_err(|e| unavailable(format!("mutation durable but external high-water mark not advanced: {}", e.detail)))?;
        }
        Ok(())
    }
}

impl OneTimeStateLedger for FileLedger {
    fn allocate(&self, key_id: &KeyId, key_epoch: Epoch, generation: Epoch, session_id: &SigningSessionId) -> OicResult<OneTimeStateRecord> {
        let mut inner = self.inner.lock();
        let plan = inner.state.plan_allocate(key_id, key_epoch, generation, session_id)?;
        self.commit(&mut inner, &plan.mutation)?;
        output_record(plan.output)
    }

    fn consume(&self, record_id: &str, message_hash: Hash32) -> OicResult<()> {
        let mut inner = self.inner.lock();
        let plan = inner.state.plan_consume(record_id, message_hash)?;
        self.commit(&mut inner, &plan.mutation)
    }

    fn get(&self, record_id: &str) -> OicResult<Option<OneTimeStateRecord>> {
        Ok(self.inner.lock().state.get(record_id))
    }

    fn tombstone_generations_before(&self, key_id: &KeyId, generation: Epoch) -> OicResult<u64> {
        let mut inner = self.inner.lock();
        match inner.state.plan_tombstone(key_id, generation) {
            None => Ok(0),
            Some(plan) => {
                self.commit(&mut inner, &plan.mutation)?;
                Ok(output_count(plan.output))
            }
        }
    }

    /// See [`OneTimeStateLedger::claim_native_nonce`]. The claim is in the
    /// fsync'd log before this returns, so it survives a restart.
    fn claim_native_nonce(&self, slot: &NativeNonceSlot, operation: &OperationFamilyId) -> OicResult<()> {
        let mut inner = self.inner.lock();
        match inner.state.plan_claim(&slot.slot_id(), operation)? {
            None => Ok(()),
            Some(m) => self.commit(&mut inner, &m),
        }
    }

    /// See [`OneTimeStateLedger::claim_bound_nonce`]. The claim is in the
    /// fsync'd log (format [`LOG_FORMAT_V2`]) and past the external mark
    /// before this returns.
    fn claim_bound_nonce(&self, claim: &BoundNonceClaim) -> OicResult<()> {
        let mut inner = self.inner.lock();
        match inner.state.plan_bound_claim(claim)? {
            None => Ok(()),
            Some(m) => self.commit(&mut inner, &m),
        }
    }

    fn bound_nonce(&self, slot: &NativeNonceSlot) -> OicResult<Option<BoundNonceRecord>> {
        Ok(self.inner.lock().state.bound.get(&slot.slot_id()).cloned())
    }

    fn record_bound_signature(&self, claim: &BoundNonceClaim, signature: &SignatureBytes) -> OicResult<()> {
        let mut inner = self.inner.lock();
        match inner.state.plan_bound_signature(claim, signature)? {
            None => Ok(()),
            Some(m) => self.commit(&mut inner, &m),
        }
    }
}

/// Replay a log. Returns the state and the length of the well-formed prefix
/// (shorter than `bytes` only when the final frame is torn).
fn replay(bytes: &[u8]) -> OicResult<(LedgerState, u64)> {
    let mut state = LedgerState::default();
    let mut off = 0usize;
    while off < bytes.len() {
        let rest = &bytes[off..];
        if rest.len() < 4 {
            break; // torn length prefix
        }
        let len = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        if len > MAX_FRAME_LEN {
            return Err(recovery(format!("one-time ledger frame at offset {off} has invalid length {len}")));
        }
        let total = 4 + len + CHECKSUM_LEN;
        if rest.len() < total {
            break; // torn payload or checksum
        }
        let payload = &rest[4..4 + len];
        if sha256(payload).0[..] != rest[4 + len..total] {
            return Err(recovery(format!("one-time ledger frame at offset {off} fails its checksum")));
        }
        let entry: LogEntry =
            from_canonical_bytes(payload).map_err(|e| recovery(format!("one-time ledger frame at offset {off} undecodable: {}", e.detail)))?;
        if entry.format != entry.mutation.format() {
            return Err(recovery(format!("unknown one-time ledger format {} for this entry", entry.format)));
        }
        if entry.sequence != state.sequence + 1 {
            return Err(recovery(format!("one-time ledger sequence gap: expected {}, found {}", state.sequence + 1, entry.sequence)));
        }
        state
            .apply(&entry.mutation)
            .map_err(|e| recovery(format!("one-time ledger entry {} is inconsistent: {}", entry.sequence, e.detail)))?;
        off += total;
    }
    Ok((state, off as u64))
}

fn hwm_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".hwm");
    PathBuf::from(s)
}

fn read_hwm(path: &Path) -> OicResult<u64> {
    match fs::read_to_string(hwm_path(path)) {
        Ok(s) => s.trim().parse::<u64>().map_err(|_| recovery("one-time ledger high-water-mark sidecar is corrupt")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(unavailable(e)),
    }
}

fn sync_dir(path: &Path) -> OicResult<()> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        if let Ok(d) = fs::File::open(dir) {
            d.sync_all().map_err(unavailable)?;
        }
    }
    Ok(())
}

fn write_atomic(path: &Path, bytes: &[u8]) -> OicResult<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    {
        let mut f = fs::File::create(&tmp).map_err(unavailable)?;
        f.write_all(bytes).map_err(unavailable)?;
        f.sync_all().map_err(unavailable)?;
    }
    fs::rename(&tmp, path).map_err(unavailable)?;
    sync_dir(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `raise_to` refuses an epoch below the floor another instance on the
    /// same directory raised, and raises it otherwise.
    #[test]
    fn raise_to_refuses_below_a_floor_another_instance_raised() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (FileKeyEpochFloor::new(dir.path()), FileKeyEpochFloor::new(dir.path()));
        let key = KeyId::unchecked("k");
        a.advance(&key, Epoch(5)).unwrap();
        assert_eq!(b.raise_to(&key, Epoch(4)).unwrap_err().code, ErrorCode::ResourceConflict);
        assert_eq!(a.load(&key).unwrap(), Epoch(5), "the refusal left the floor alone");
        b.raise_to(&key, Epoch(5)).expect("the floor epoch itself passes");
        b.raise_to(&key, Epoch(6)).unwrap();
        assert_eq!(a.load(&key).unwrap(), Epoch(6));
        // A fresh key claims an unused key ID once.
        let fresh = KeyId::unchecked("fresh");
        a.claim(&fresh, Epoch(1)).unwrap();
        assert_eq!(b.claim(&fresh, Epoch(1)).unwrap_err().code, ErrorCode::ResourceConflict);
        assert_eq!(b.claim(&key, Epoch(7)).unwrap_err().code, ErrorCode::ResourceConflict);
        // Epoch 0 reads as no floor, so neither step takes it.
        let zero = KeyId::unchecked("zero");
        assert_eq!(a.raise_to(&zero, Epoch(0)).unwrap_err().code, ErrorCode::InvalidRequest);
        assert_eq!(a.claim(&zero, Epoch(0)).unwrap_err().code, ErrorCode::InvalidRequest);
    }

    /// A parent sync that failed after the floor directory was created is
    /// repeated by a new instance: the anchor it syncs up to is recorded in
    /// the directory, not taken from what exists when the instance opens.
    #[test]
    fn a_new_instance_repeats_a_failed_parent_sync() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let witness = root.path().join("witness");
        fs::create_dir(&witness).unwrap();
        let key = KeyId::unchecked("k");
        // Write and search, not read: the floor directory can be created
        // under `witness`, but `witness` cannot be opened to sync it.
        fs::set_permissions(&witness, fs::Permissions::from_mode(0o300)).unwrap();
        if fs::File::open(&witness).is_ok() {
            // A privileged runner ignores the mode; nothing to fault here.
            fs::set_permissions(&witness, fs::Permissions::from_mode(0o700)).unwrap();
            return;
        }
        let first = FileKeyEpochFloor::new(witness.join("floors"));
        assert_eq!(first.advance(&key, Epoch(1)).unwrap_err().code, ErrorCode::AuthorityUnavailable);
        assert!(witness.join("floors").exists(), "the directory was created before the sync failed");
        let second = FileKeyEpochFloor::new(witness.join("floors"));
        assert_eq!(second.advance(&key, Epoch(1)).unwrap_err().code, ErrorCode::AuthorityUnavailable, "the new instance syncs the parent again");
        fs::set_permissions(&witness, fs::Permissions::from_mode(0o700)).unwrap();
        second.advance(&key, Epoch(1)).unwrap();
        assert_eq!(second.load(&key).unwrap(), Epoch(1));
    }

    /// A floor directory is only made inside a parent that already exists:
    /// a parent this code created could be taken as another instance's
    /// anchor before its own entry was synced.
    #[test]
    fn a_floor_needs_an_existing_parent() {
        let root = tempfile::tempdir().unwrap();
        let floor = FileKeyEpochFloor::new(root.path().join("missing").join("floors"));
        assert_eq!(floor.advance(&KeyId::unchecked("k"), Epoch(1)).unwrap_err().code, ErrorCode::AuthorityUnavailable);
        assert!(!root.path().join("missing").exists(), "no parent was created");
        // A floor directory is no anchor: its creator may not have synced
        // its entry yet, so a floor nested in it is refused.
        let outer = FileKeyEpochFloor::new(root.path().join("new"));
        outer.advance(&KeyId::unchecked("k"), Epoch(1)).unwrap();
        let nested = FileKeyEpochFloor::new(root.path().join("new").join("floors"));
        assert_eq!(nested.advance(&KeyId::unchecked("k"), Epoch(1)).unwrap_err().code, ErrorCode::InvalidRequest);
        assert!(!root.path().join("new").join("floors").exists());
    }

    /// Instances in one process that create the same floor directory at
    /// once each stage under a name of their own: whichever rename wins,
    /// the directory holds its `.anchor`, every instance records its floor
    /// and no staging directory is left behind.
    #[test]
    fn concurrent_instances_create_one_anchored_floor() {
        for round in 0..20 {
            let root = tempfile::tempdir().unwrap();
            let dir = root.path().join("floors");
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
            let threads: Vec<_> = (0..8u64)
                .map(|i| {
                    let (dir, barrier) = (dir.clone(), barrier.clone());
                    std::thread::spawn(move || {
                        let floor = FileKeyEpochFloor::new(dir);
                        barrier.wait();
                        floor.advance(&KeyId::unchecked(format!("k{i}")), Epoch(i + 1))
                    })
                })
                .collect();
            for t in threads {
                t.join().unwrap().unwrap();
            }
            assert_eq!(fs::read(dir.join(".anchor")).unwrap(), root.path().as_os_str().as_encoded_bytes(), "round {round}");
            let left: Vec<_> = fs::read_dir(root.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
            assert_eq!(left, vec![std::ffi::OsString::from("floors")], "round {round}");
            let floor = FileKeyEpochFloor::new(&dir);
            assert!((0..8u64).all(|i| floor.load(&KeyId::unchecked(format!("k{i}"))).unwrap() == Epoch(i + 1)), "round {round}");
        }
    }

    /// The floor directory's creation is synced up to the nearest ancestor
    /// that existed, not through ancestors the service cannot read.
    #[test]
    fn advance_syncs_only_up_to_the_existing_ancestor() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let private = root.path().join("private");
        let witness = private.join("witness");
        fs::create_dir_all(&witness).unwrap();
        let floor = FileKeyEpochFloor::new(witness.join("floors"));
        // Search permission only: the service reaches the witness by path
        // but cannot open `private` for reading.
        fs::set_permissions(&private, fs::Permissions::from_mode(0o100)).unwrap();
        let result = floor.advance(&KeyId::unchecked("k"), Epoch(1));
        fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
        result.unwrap();
        assert_eq!(floor.load(&KeyId::unchecked("k")).unwrap(), Epoch(1));
    }

    #[test]
    fn record_id_is_length_prefixed() {
        let a = record_id_for(&KeyId::unchecked("ab"), Epoch(1), Epoch(1), &SigningSessionId::unchecked("c"), 0);
        let b = record_id_for(&KeyId::unchecked("a"), Epoch(1), Epoch(1), &SigningSessionId::unchecked("bc"), 0);
        assert_ne!(a, b);
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn replay_rejects_sequence_gap() {
        let entry = LogEntry {
            format: LOG_FORMAT.into(),
            sequence: 2,
            mutation: Mutation::Tombstone { key_id: KeyId::unchecked("k"), generation: Epoch(1) },
        };
        let payload = canonical_bytes(&entry).unwrap();
        let mut frame = (payload.len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(&payload);
        frame.extend_from_slice(&sha256(&payload).0);
        let err = replay(&frame).unwrap_err();
        assert_eq!(err.code, ErrorCode::RecoveryRequired);
    }
}
