//! Stable error codes (RFC 0001 §13.3). Errors never carry secrets or
//! transcript contents; `detail` is a short operator-facing reason.
//!
//! How to use it: return [`OicResult`] from fallible calls, build errors with
//! the named constructors on [`OicError`], and match on [`ErrorCode`] rather
//! than on `detail` text, which may change.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Stable machine-readable error code (RFC 0001 §13.3).
///
/// How to use it: match on `err.code` to decide what to do next, and show
/// `err.detail` to an operator. Codes serialize as SCREAMING_SNAKE_CASE
/// (`POLICY_DENIED`) and are part of the API, so never rename one. Every crate
/// reports failures through [`OicError`] with one of these codes; for
/// example `crates/audit/tests/audit.rs` and
/// `crates/authorization-state/tests/authority.rs` assert on them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    /// The chain, scheme, asset, or operation is not supported. Adapters
    /// return it instead of summarising an unknown transaction.
    UnsupportedCapability,
    /// The candidate bytes cannot be decoded or do not match what was claimed.
    UnverifiableTransaction,
    /// The policy kernel or the authority denied the operation.
    PolicyDenied,
    /// The request names a policy epoch that is no longer active.
    StalePolicy,
    /// More valid approval grants are needed before this step.
    ApprovalRequired,
    /// A rolling exposure or fee budget would be exceeded.
    BudgetExceeded,
    /// A native resource (nonce, UTXO, sequence...) is already reserved.
    ResourceConflict,
    /// Evidence or a receipt is older than the allowed age, or has expired.
    StaleEvidence,
    /// A signature may exist but its fate is unknown; retain exposure and
    /// reconcile before retrying.
    IssuanceUncertain,
    /// Stored state is missing, rolled back, or corrupt; recover it before
    /// the component continues.
    RecoveryRequired,
    /// The authorization-state authority cannot be reached or cannot commit.
    AuthorityUnavailable,
    /// An object is bound to a different institution, environment, vault,
    /// candidate, or session than the one it was presented for.
    ScopeMismatch,
    /// A signature is missing, malformed, from an unknown key, or does not verify.
    InvalidSignature,
    /// A freeze covers this scope, or the chain reports the account frozen.
    Frozen,
    /// The named object does not exist.
    NotFound,
    /// The request conflicts with existing state (duplicate id, wrong version).
    Conflict,
    /// The request is malformed or out of bounds.
    InvalidRequest,
    /// An internal invariant failed. Treat as a bug; never retry blindly.
    Internal,
    /// A peer or message does not match the validated network roster.
    RosterMismatch,
    /// The peer is not admitted by the current roster.
    PeerNotAdmitted,
    /// A node's signer-instance generation differs from the roster's.
    StaleGeneration,
    /// Independent verifiers produced different verification attestations.
    AttestationDisagreement,
    /// A signing or peer session was refused.
    SessionRejected,
    /// The node has been halted and refuses new work.
    NodeHalted,
    /// The replicated ordering layer cannot order the request now.
    OrderingUnavailable,
    /// A threshold-signing participant sent protocol output that fails the
    /// backend's public checks: a signature share that does not verify
    /// against its verifying share and commitments, or a round message
    /// whose proof fails. [`OicError::culprits`] names who sent it. Read it
    /// as "this session is dead and these participants caused it"; retry
    /// in a new session without them.
    MisbehavingParticipant,
}

/// Error returned by every OIC crate: a stable [`ErrorCode`] plus a short
/// operator-facing `detail`.
///
/// How to use it: build one with a constructor named after the code, such as
/// `OicError::policy_denied("destination not allowed")`, or with
/// [`OicError::new`] for codes without one. It displays as
/// `<Code>: <detail>` and serializes as `{"code": "...", "detail": "..."}`.
/// Never put secrets, key material, or protocol transcripts in `detail`.
#[derive(Clone, Debug, PartialEq, Eq, Error, Serialize, Deserialize)]
#[error("{code:?}: {detail}")]
pub struct OicError {
    /// What went wrong, as a stable code callers match on.
    pub code: ErrorCode,
    /// Short operator-facing reason. Never carries secrets or transcripts.
    pub detail: String,
    /// Participants a threshold-signing backend identified as the cause of
    /// this failure (identifiable abort). Empty for every other error.
    ///
    /// Set it with [`OicError::misbehaving`] or [`OicError::with_culprits`];
    /// read it to find whom to exclude from the next session and what to
    /// record in the audit trail. Omitted from the serialized form when
    /// empty, so errors without culprits encode exactly as before.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub culprits: Vec<crate::ParticipantId>,
    /// Whether whoever built this error checked the evidence behind
    /// [`OicError::culprits`] itself (for example the coordinator verified the
    /// identity-signed shares), rather than relaying another party's report.
    /// Only confirmed culprits are proven; an unconfirmed list is an
    /// accusation. Set it with [`OicError::with_confirmed_culprits`];
    /// omitted from the serialized form when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub culprits_confirmed: bool,
    /// Participants that did not answer, or answered after the signed
    /// session deadline: a weaker finding than [`OicError::culprits`].
    /// Silence can come from the network as well as from the participant, so
    /// it never proves misbehaviour; use it to order the next session's
    /// signers, not to exclude anyone for good. Empty for every other error.
    ///
    /// Set it with [`OicError::with_unresponsive`]. Omitted from the
    /// serialized form when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unresponsive: Vec<crate::ParticipantId>,
}

impl OicError {
    /// Build an error with any `code`; prefer the named constructors below.
    pub fn new(code: ErrorCode, detail: impl Into<String>) -> Self {
        OicError { code, detail: detail.into(), culprits: Vec::new(), culprits_confirmed: false, unresponsive: Vec::new() }
    }
    /// A [`ErrorCode::MisbehavingParticipant`] error naming `culprits`.
    ///
    /// Use it in a threshold backend when a check of public protocol data
    /// proves which participants sent bad output, for example
    /// `OicError::misbehaving(vec![bob], "signature share from bob does not verify")`.
    /// The list is sorted and deduplicated.
    pub fn misbehaving(culprits: Vec<crate::ParticipantId>, detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::MisbehavingParticipant, detail).with_culprits(culprits)
    }
    /// Return this error with `culprits` added to [`OicError::culprits`]
    /// (sorted, deduplicated). Use it to carry a backend's attribution
    /// through a wrapping error, such as the coordinator's
    /// `IssuanceUncertain`.
    pub fn with_culprits(mut self, culprits: impl IntoIterator<Item = crate::ParticipantId>) -> Self {
        self.culprits.extend(culprits);
        self.culprits.sort();
        self.culprits.dedup();
        self
    }
    /// Return this error marked as having confirmed its culprits itself (see
    /// [`OicError::culprits_confirmed`]). Call it only after checking the
    /// signed evidence, never for a relayed report.
    pub fn with_confirmed_culprits(mut self) -> Self {
        self.culprits_confirmed = true;
        self
    }
    /// Return this error with `participants` added to
    /// [`OicError::unresponsive`] (sorted, deduplicated). It names who stayed
    /// silent past a deadline; it is not an accusation of misbehaviour.
    pub fn with_unresponsive(mut self, participants: impl IntoIterator<Item = crate::ParticipantId>) -> Self {
        self.unresponsive.extend(participants);
        self.unresponsive.sort();
        self.unresponsive.dedup();
        self
    }
    /// Build an [`ErrorCode::UnsupportedCapability`] error with `detail`.
    pub fn unsupported(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::UnsupportedCapability, detail)
    }
    /// Build an [`ErrorCode::UnverifiableTransaction`] error with `detail`.
    pub fn unverifiable(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::UnverifiableTransaction, detail)
    }
    /// Build an [`ErrorCode::PolicyDenied`] error with `detail`.
    pub fn policy_denied(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::PolicyDenied, detail)
    }
    /// Build an [`ErrorCode::ScopeMismatch`] error with `detail`.
    pub fn scope(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::ScopeMismatch, detail)
    }
    /// Build an [`ErrorCode::InvalidSignature`] error with `detail`.
    pub fn invalid_signature(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidSignature, detail)
    }
    /// Build an [`ErrorCode::StaleEvidence`] error with `detail`.
    pub fn stale_evidence(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::StaleEvidence, detail)
    }
    /// Build an [`ErrorCode::BudgetExceeded`] error with `detail`.
    pub fn budget(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::BudgetExceeded, detail)
    }
    /// Build an [`ErrorCode::ResourceConflict`] error with `detail`.
    pub fn resource_conflict(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::ResourceConflict, detail)
    }
    /// Build an [`ErrorCode::InvalidRequest`] error with `detail`.
    pub fn invalid_request(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidRequest, detail)
    }
    /// Build an [`ErrorCode::Internal`] error with `detail`.
    pub fn internal(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::Internal, detail)
    }
}

/// Result type of every fallible OIC call: `Ok(T)` or an [`OicError`].
pub type OicResult<T> = Result<T, OicError>;
