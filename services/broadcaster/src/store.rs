//! Durable submission records (RFC 0001 §12.2).
//!
//! A [`SubmissionRecord`] is written with a [`AttemptOutcome::Pending`]
//! attempt *before* the signed bytes are handed to the chain. If the process
//! dies after that write and before the acknowledgement is recorded, the
//! reopened store still shows the pending attempt, which
//! [`crate::Broadcaster::recover`] turns into `SUBMISSION_UNKNOWN` — never into
//! "not sent".
//!
//! How to use it: pass a [`FileSubmissionStore`] to the broadcaster in a
//! deployment (reopen the same path after a restart) and a
//! [`MemorySubmissionStore`] in tests. Records are written only by the
//! broadcaster; read them with `Broadcaster::record`.

use crate::durable::JsonLines;
use oic_adapter_api::SignedTransaction;
use oic_domain_types::*;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

/// Outcome of one hand-off of the signed bytes to a chain client.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptOutcome {
    /// Durably recorded, chain call in flight (or the process died here).
    Pending,
    /// The client acknowledged acceptance into its mempool/queue. Not inclusion.
    /// `tx_id` is the id the client returned; `at` is when it was recorded.
    Acknowledged { tx_id: ChainTxId, at: UnixSeconds },
    /// The client reported an error. An RPC error is not proof the bytes
    /// were not accepted (A18), so the submission is unknown, not failed.
    /// `code` and `detail` are the client's; `at` is when it was recorded.
    ErrorReported { code: ErrorCode, detail: String, at: UnixSeconds },
    /// Found `Pending` after a restart: the outcome is unknown.
    /// `recovered_at` is when `recover` found it.
    Interrupted { recovered_at: UnixSeconds },
}

/// One hand-off of a candidate's signed bytes to a chain client, recorded
/// before the call and updated with its outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmissionAttempt {
    /// 1-based attempt number within the candidate.
    pub attempt: u32,
    /// When the pending attempt was durably recorded.
    pub started_at: UnixSeconds,
    /// What the client reported, or `Pending` / `Interrupted`.
    pub outcome: AttemptOutcome,
}

/// Everything the broadcaster knows about one operation family's signed
/// transaction. The signed bytes are retained so that invalidation can be
/// proved against exactly what may exist (§5.4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmissionRecord {
    /// The family this record tracks (the store key).
    pub operation_family_id: OperationFamilyId,
    /// The profile the candidate was built for.
    pub chain_profile_id: ChainProfileId,
    /// The profile's network.
    pub network_id: NetworkId,
    /// The current candidate (the highest submitted revision, unless the
    /// chain included a superseded one).
    pub candidate: Candidate,
    /// The current candidate's signed bytes.
    pub signed: SignedTransaction,
    /// The current candidate's hand-offs, oldest first.
    pub attempts: Vec<SubmissionAttempt>,
    /// Lifecycle as last reported by the authority, or `SUBMISSION_UNKNOWN` /
    /// `ISSUANCE_UNKNOWN` while the broadcaster cannot know the outcome.
    pub lifecycle: LifecycleState,
    /// Inclusion block of the last agreeing observation, cleared by a reorg.
    pub last_inclusion: Option<StateReference>,
    /// The last observation fed to the authority.
    pub last_observation: Option<ChainObservation>,
    /// Conflicting sources were observed; nothing is fed to the authority any more.
    pub quarantined: bool,
    /// When the record was first written.
    pub created_at: UnixSeconds,
    /// When the record was last written.
    pub updated_at: UnixSeconds,
    /// Earlier candidates of this family that [`crate::Broadcaster::submit`]
    /// replaced with a higher revision (RFC 0001 §9.4), oldest first. Their
    /// signed bytes may still execute, so `poll` keeps watching them and
    /// promotes whichever one the chain includes back to the current fields;
    /// `resolve_unknown` must account for every one of them. Absent in
    /// records written before replacement existed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub superseded: Vec<SupersededCandidate>,
    /// Set by [`crate::Broadcaster::request_cancel`]. A request only: the
    /// signed bytes may still execute and the exposure stays reserved until
    /// chain evidence resolves the family (§12.2). Afterwards the broadcaster
    /// refuses rebroadcasts and replacement candidates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancel_requested_at: Option<UnixSeconds>,
    /// Every candidate [`crate::Broadcaster::submit_cancellation`] accepted:
    /// same-resource transactions that move no asset and, once final,
    /// invalidate every other candidate of the family (RFC 0001 §12.2).
    /// Kept per candidate so an earlier cancellation the chain includes, and
    /// `poll` promotes, is still known as one. Their bytes stay
    /// broadcastable after the cancel request, because sending them only
    /// helps the transfer not land.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cancellation_candidate_ids: Vec<CandidateId>,
}

/// A replaced candidate whose signed bytes may still be on the network.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupersededCandidate {
    /// The replaced candidate.
    pub candidate: Candidate,
    /// Its signed bytes.
    pub signed: SignedTransaction,
    /// Its own hand-offs to the chain, kept when it was replaced.
    pub attempts: Vec<SubmissionAttempt>,
}

impl SubmissionRecord {
    /// Every candidate whose signed bytes may exist: the current one first,
    /// then the superseded ones.
    pub fn possibly_issued(&self) -> Vec<(&Candidate, &SignedTransaction)> {
        std::iter::once((&self.candidate, &self.signed)).chain(self.superseded.iter().map(|s| (&s.candidate, &s.signed))).collect()
    }

    /// Make superseded candidate `index` current again (the chain included
    /// it), moving the current one into its place.
    pub(crate) fn promote(&mut self, index: usize) {
        let s = &mut self.superseded[index];
        std::mem::swap(&mut s.candidate, &mut self.candidate);
        std::mem::swap(&mut s.signed, &mut self.signed);
        std::mem::swap(&mut s.attempts, &mut self.attempts);
    }

    /// True when the current candidate is one of the family's accepted
    /// cancellations.
    pub fn current_is_cancellation(&self) -> bool {
        self.cancellation_candidate_ids.contains(&self.candidate.candidate_id)
    }

    /// True when some attempt has no known outcome or reported an error.
    pub fn has_unknown_attempt(&self) -> bool {
        self.attempts.iter().any(|a| !matches!(a.outcome, AttemptOutcome::Acknowledged { .. }))
    }
}

/// Durable store of submission records keyed by operation family.
pub trait SubmissionStore: Send + Sync {
    /// Insert or replace the record for its family. Durable when `Ok`.
    fn put(&self, record: &SubmissionRecord) -> OicResult<()>;
    /// The latest record for `family`, or `None`.
    fn get(&self, family: &OperationFamilyId) -> OicResult<Option<SubmissionRecord>>;
    /// Every record, one per family.
    fn list(&self) -> OicResult<Vec<SubmissionRecord>>;
}

/// Non-durable store for tests and embedding.
#[derive(Default)]
pub struct MemorySubmissionStore(Mutex<BTreeMap<OperationFamilyId, SubmissionRecord>>);

impl MemorySubmissionStore {
    /// An empty store; everything is lost when it is dropped.
    pub fn new() -> Self {
        Self::default()
    }
}

impl SubmissionStore for MemorySubmissionStore {
    fn put(&self, record: &SubmissionRecord) -> OicResult<()> {
        self.0.lock().insert(record.operation_family_id.clone(), record.clone());
        Ok(())
    }
    fn get(&self, family: &OperationFamilyId) -> OicResult<Option<SubmissionRecord>> {
        Ok(self.0.lock().get(family).cloned())
    }
    fn list(&self) -> OicResult<Vec<SubmissionRecord>> {
        Ok(self.0.lock().values().cloned().collect())
    }
}

/// Purpose label authenticated into every sealed submission journal line.
pub const SEALED_SUBMISSIONS_PURPOSE: &str = "OIC/AT_REST/submissions/v1";

/// Append-only JSON-lines file of record snapshots; the last snapshot of a
/// family wins on reload. Every `put` is fsynced before it returns.
pub struct FileSubmissionStore {
    inner: Mutex<(JsonLines, BTreeMap<OperationFamilyId, SubmissionRecord>)>,
}

impl FileSubmissionStore {
    /// Open (or create) the file at `path` and load the last snapshot of
    /// every family. A torn last line (a crash mid-append) is truncated away;
    /// a complete line that does not parse is `RecoveryRequired`, and an I/O
    /// failure `AuthorityUnavailable`. Test:
    /// `tests/evm.rs::crash_before_ack_reopens_as_submission_unknown_then_resolves`.
    pub fn open(path: impl AsRef<Path>) -> OicResult<Self> {
        Self::open_keyed(path.as_ref(), None)
    }

    /// Open (or create) a journal sealed at rest under `key` (RFC 0003 §8.1:
    /// records carry candidates and signed transactions, which are Class C).
    /// Every line is sealed with purpose [`SEALED_SUBMISSIONS_PURPOSE`]; a
    /// plaintext line, a line sealed under another key, or a modified one is
    /// `RecoveryRequired`, and [`FileSubmissionStore::open`] refuses a sealed
    /// journal. Torn-tail recovery is as for `open`. Test:
    /// `tests/evm.rs::sealed_submission_journal_hides_class_c_and_needs_its_key`.
    pub fn open_sealed(path: impl AsRef<Path>, key: oic_at_rest::AtRestKey) -> OicResult<Self> {
        Self::open_keyed(path.as_ref(), Some(key))
    }

    fn open_keyed(path: &Path, key: Option<oic_at_rest::AtRestKey>) -> OicResult<Self> {
        let (file, rows) = JsonLines::open::<SubmissionRecord>(path, key.map(|key| (key, SEALED_SUBMISSIONS_PURPOSE)))?;
        let mut map = BTreeMap::new();
        for r in rows {
            map.insert(r.operation_family_id.clone(), r);
        }
        Ok(FileSubmissionStore { inner: Mutex::new((file, map)) })
    }

    /// The file this store appends to.
    pub fn path(&self) -> std::path::PathBuf {
        self.inner.lock().0.path().to_path_buf()
    }
}

impl SubmissionStore for FileSubmissionStore {
    fn put(&self, record: &SubmissionRecord) -> OicResult<()> {
        let mut g = self.inner.lock();
        g.0.append(record)?;
        g.1.insert(record.operation_family_id.clone(), record.clone());
        Ok(())
    }
    fn get(&self, family: &OperationFamilyId) -> OicResult<Option<SubmissionRecord>> {
        Ok(self.inner.lock().1.get(family).cloned())
    }
    fn list(&self) -> OicResult<Vec<SubmissionRecord>> {
        Ok(self.inner.lock().1.values().cloned().collect())
    }
}
