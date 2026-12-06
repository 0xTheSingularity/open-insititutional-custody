//! # oic-audit
//!
//! Append-only audit storage with independent signed checkpoints (RFC 0001
//! §14).
//!
//! * Every [`AuditEvent`](oic_domain_types::AuditEvent) is hash chained:
//!   `event_hash = SHA256("OIC/AUDIT/v1" || CanonicalEncode(body))` and
//!   `body.previous_event_hash` is the previous event's hash (`Hash32::ZERO`
//!   for sequence 1). Sequences start at 1 and increase by exactly one.
//! * Every event is signed (Ed25519, `verify_strict`) over its event hash by
//!   the audit service key named in `service_key_id`.
//! * [`AuditCheckpoint`]s are signed `(sequence, head_event_hash)` pairs that
//!   independent witnesses hold. Hash chaining alone does not stop an operator
//!   from presenting two different histories; comparing independently held
//!   checkpoints ([`compare_checkpoints`], [`first_divergence`]) does.
//! * [`MemoryAuditLog`] and [`FileAuditLog`] implement [`AuditLog`]; the file
//!   log is an fsynced, length-prefixed canonical CBOR frame file that is
//!   replayed and fully re-verified on open.
//! * [`AuthorityAuditSink`] adapts the authorization-state authority's
//!   [`AuditSink`](oic_authorization_state::AuditSink) to an [`AuditLog`].
//!
//! Secrets never belong in an audit log; [`AuditLog::append`] implementations
//! run [`validate_append`], which includes a cheap redaction guard.
//!
//! ## How to use it
//!
//! 1. Build an [`AuditLogConfig`] from the audit service key id, its Ed25519
//!    signing key, and a [`Clock`](oic_authorization_state::Clock).
//! 2. Open a [`FileAuditLog`] (durable) or a [`MemoryAuditLog`] (tests,
//!    witnesses) and [`AuditLog::append`] events; append refuses oversized or
//!    empty labels and secret-looking details with `InvalidRequest`.
//! 3. Give readers [`AuditLog::events_since`] and the service public key; they
//!    run [`verify_chain`]. Hand [`AuditLog::checkpoint`] output to
//!    independent witnesses, which compare checkpoints with
//!    [`compare_checkpoints`].
//! 4. To audit an authorization-state authority, wrap the log in an
//!    [`AuthorityAuditSink`] and monitor its
//!    [`failure_count`](AuthorityAuditSink::failure_count).
//!
//! ```
//! use oic_audit::*;
//! use oic_authorization_state::ManualClock;
//! use oic_domain_types::*;
//! use std::{collections::BTreeMap, sync::Arc};
//! let key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
//! let config = AuditLogConfig::new(KeyId::unchecked("audit-key-1"), key, Arc::new(ManualClock::new(1_700_000_000)));
//! let log = MemoryAuditLog::new(config);
//! log.append("operator:alice", "intent.created", BTreeMap::new(), Epoch(1), "created").unwrap();
//! let head = verify_chain(&log.events_since(0, 100).unwrap(), &log.verifying_key(), None).unwrap();
//! assert_eq!(head.0, 1);
//! // Secret-looking details are refused.
//! assert!(log.append("operator:alice", "x", BTreeMap::new(), Epoch(1), "seed: abc").is_err());
//! ```
//!
//! `tests/audit.rs` covers the rest: `appends_chain_and_verify`,
//! `chain_verification_detects_tampering`, `append_validation_and_redaction_guard`,
//! the `file_log_*` tests (persistence, torn tails, rollback),
//! `checkpoints_sign_and_detect_divergence`, and the `authority_sink_*` tests.

mod chain;
mod checkpoint;
mod file;
mod memory;
mod sink;

pub use chain::*;
pub use checkpoint::*;
pub use file::*;
pub use memory::*;
pub use sink::*;

/// Domain tags local to the audit service. Never chain-native signing domains.
///
/// Callers rarely use these directly: [`derive_event_id`],
/// [`audit_checkpoint_hash`], [`object_commitment`], and
/// [`authority_event_commitment`] apply them.
pub mod audit_domains {
    /// Content hash from which an event's `event_id` is derived (every body
    /// field except `event_id` itself).
    pub const AUDIT_EVENT_ID: &str = "OIC/AUDIT_EVENT_ID/v1";
    /// Signed audit checkpoint body.
    pub const AUDIT_CHECKPOINT: &str = "OIC/AUDIT_CHECKPOINT/v1";
    /// Commitment to an identifier-only object referenced by an audit event.
    pub const AUDIT_OBJECT: &str = "OIC/AUDIT_OBJECT/v1";
    /// Commitment to a complete authority event.
    pub const AUTHORITY_EVENT: &str = "OIC/AUTHORITY_EVENT/v1";
}
