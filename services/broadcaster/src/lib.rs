//! # oic-service-broadcaster
//!
//! Hands already signed transactions to a chain and reports what the chain
//! actually shows to the authorization-state authority (RFC 0001 §12).
//!
//! * [`Broadcaster::submit`] durably records a pending
//!   [`SubmissionAttempt`] *before* the chain call. A crash between that
//!   record and the acknowledgement is recovered as `SUBMISSION_UNKNOWN`
//!   ([`Broadcaster::recover`]), never as "not sent". A client error is also
//!   `SUBMISSION_UNKNOWN`: an RPC failure claim is not evidence (A18).
//! * [`Broadcaster::poll`] fetches evidence from every configured
//!   [`EvidenceSourceId`](oic_domain_types::EvidenceSourceId) of a
//!   [`ChainClient`], runs the pinned adapter's `observe` per source and
//!   compares. Agreement feeds one observation (`Included`, `Finalized`,
//!   `Reorged`) to the authority; disagreement feeds `Conflict`, which
//!   quarantines the family, after which nothing more is fed (A30). Only
//!   evidence anchored at the profile's finality commitment may produce
//!   `Finalized`. A transaction that disappears after inclusion is reported
//!   `Reorged`, which keeps its exposure (A31).
//! * [`Broadcaster::resolve_unknown`] first looks for the transaction on chain
//!   and otherwise asks the adapter to `prove_invalidation` from the
//!   possibly issued signed bytes; only unanimous `Definitive` proofs release
//!   the reservation.
//! * Replacement and cancellation after dispatch (§9.4, §12.2):
//!   [`Broadcaster::submit`] of a higher revision of the same family keeps
//!   the earlier candidate in [`SubmissionRecord::superseded`] and watches
//!   both; [`Broadcaster::request_cancel`] records a cancel request that
//!   stops rebroadcasts and replacements but guarantees nothing on chain.
//! * [`ChainBroadcaster`] works over any authority seam: the local
//!   `Authority` ([`Broadcaster`]) or a channel-12 RPC client on a gateway.
//! * [`SubmissionStore`] has in-memory and append-only fsynced JSON-lines
//!   file implementations.
//!
//! How to use it: build a [`Broadcaster`] (or [`ChainBroadcaster`]) over the
//! authority, a [`SubmissionStore`] and a clock; call
//! [`Broadcaster::register_network`] once per chain profile with its pinned
//! adapter and a [`ChainClient`]; then `submit` each verified signed
//! transaction and `poll` until the lifecycle is terminal. After a restart
//! call `recover`, then `resolve_unknown` for each family it returns. The
//! simulator clients in this crate exist for tests and the local stack.
//! `tests/evm.rs::evm_submitted_included_finalized_settles_exposure` shows the
//! happy path, `tests/evm.rs::crash_before_ack_reopens_as_submission_unknown_then_resolves`
//! the crash path, and `tests/solana.rs`, `tests/bitcoin_xrpl.rs` and
//! `tests/cosmos_move.rs` the same on the other chain families.

mod broadcaster;
mod client;
mod durable;
mod store;

pub use broadcaster::*;
pub use client::*;
pub use store::*;
