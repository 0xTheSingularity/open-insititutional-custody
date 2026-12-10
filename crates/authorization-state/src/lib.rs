//! # oic-authorization-state
//!
//! The authorization-state authority of RFC 0001 §5: an explicitly trusted,
//! single-writer, serializable component that atomically manages
//! reservations, native resource locks, policy epochs, freezes, issuance
//! records, and idempotency.
//!
//! * [`AuthorityStore`] abstracts the serializable transactional store. Every
//!   `transact` either commits all of its writes or none of them.
//!   [`InMemoryAuthorityStore`] and [`FileAuthorityStore`] are provided; a
//!   PostgreSQL implementation can replace them behind the same trait.
//! * [`Authority`] is the logic. It never reads the system clock directly;
//!   time comes from an injected [`Clock`]. Each instance holds a fencing
//!   token; a newer writer fences all older ones (§5.2, §6.3).
//! * Receipts and checkpoints are Ed25519 signatures over domain-separated
//!   canonical hashes; [`verify_receipt`] and [`verify_checkpoint`] are what
//!   signers and witnesses run.
//! * Policy changes are ordered configuration transactions with a
//!   before/after [`ConfigDiff`]: [`Authority::propose_policy`] activates a
//!   narrowing bundle at once and schedules a widening one for the active
//!   policy's `privilege_expansion_delay_seconds`;
//!   [`Authority::activate_scheduled_policy`] applies it when due.
//!
//! This baseline is not Byzantine fault tolerant against compromise of the
//! authority itself (§5.1).
//!
//! ## How to use it
//!
//! 1. Open a store: [`FileAuthorityStore::open_sealed`] (or
//!    [`FileAuthorityStore::open_sealed_with_witness`] when a witness holds a
//!    checkpoint) for a node, [`InMemoryAuthorityStore::new`] for tests.
//! 2. Open the writer with [`Authority::open`], passing the fence token you
//!    last held, the [`AuthorityConfig`], the receipt signing key, and a
//!    [`Clock`]. A stale fence token fails with `AuthorityUnavailable`.
//!    Optionally attach an [`AuditSink`] with [`Authority::with_audit`].
//! 3. Activate a quorum-signed policy with [`Authority::set_policy`] or
//!    [`Authority::propose_policy`].
//! 4. Per operation: [`Authority::register_intent`], evaluate the kernel,
//!    [`Authority::reserve`], [`Authority::release`], then report chain
//!    evidence with [`Authority::record_observation`]. Signers check each
//!    receipt with [`verify_receipt`] before releasing output.
//! 5. Give [`Authority::checkpoint`] output to witnesses, which check it with
//!    [`verify_checkpoint`].
//!
//! Replicated deployments run the same transition through [`apply`] with an
//! explicit time instead of an [`Authority`].
//!
//! `tests/authority.rs` covers the D1 contract, for example
//! `reserve_release_receipts_verify`, `a08_concurrent_reserves_cannot_overspend`,
//! `a16_freeze_races_release_with_ordered_result`,
//! `fencing_stale_writer_is_rejected`, and
//! `file_store_round_trip_and_rollback_refusal`. `tests/approvals.rs` covers
//! ordered WebAuthn approvals, for example
//! `real_two_person_webauthn_grants_require_ordered_approval_before_reserve`.

mod approvals;
mod authority;
mod checks;
mod clock;
mod config_change;
mod receipts;
mod state;
mod store;
mod transition;

pub use approvals::*;
pub use authority::*;
pub use checks::*;
pub use clock::*;
pub use config_change::*;
pub use receipts::*;
pub use state::*;
pub use store::*;
pub use transition::*;

/// Domain tags local to the authority. Never chain-native signing domains.
pub mod authority_domains {
    /// Derivation of authority-assigned identifiers.
    pub const AUTHORITY_ID: &str = "OIC/AUTHORITY_ID/v1";
    /// Hash of a canonical authority state snapshot.
    pub const AUTHORITY_STATE: &str = "OIC/AUTHORITY_STATE/v1";
    /// Signed checkpoint body.
    pub const AUTHORITY_CHECKPOINT: &str = "OIC/AUTHORITY_CHECKPOINT/v1";
}
