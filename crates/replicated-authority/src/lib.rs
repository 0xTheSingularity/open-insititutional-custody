//! Keyless authority execution for RFC 0003 D2. Canonical commands and native
//! candidates are confidential. A block or an unsigned transition result alone
//! is never release evidence; followers require authenticated finalization and
//! contiguous local re-execution. No D1 receipt signing key enters this crate.
//!
//! ## How to use it
//!
//! 1. Pin the same [`Executor`] (authority config, [`Registry`], adapters) on
//!    every replica and follower, and build a [`FinalityTrust`] with
//!    [`FinalityTrust::from_genesis`] from the independently committed genesis
//!    roster.
//! 2. With the default `runtime` feature, fill a `FollowerConfig` and a
//!    `runtime::RuntimeConfig` (a vote key for a replica, none for a keyless
//!    follower) and call `runtime::start` with the five admitted network
//!    channels.
//! 3. Submit [`Command`] batches through `Running::proposer`; read results
//!    only from the finalized, re-executed log (`Running::progress`,
//!    `Running::verified_log`, `Running::history`).
//! 4. A signer gates release on a `VerifiedLog`, which only a synced
//!    follower can mint, and auditors check [`EquivocationEvidence`] with
//!    [`EquivocationEvidence::verify`].
//!
//! Without the `runtime` feature the crate offers only the pure parts:
//! [`AuthorityBlock`], [`Executor`], [`FinalityTrust`], and the evidence types.
//!
//! Tests: `tests/contracts.rs` (execution, finality, and follower contracts,
//! such as `authentic_three_of_four_finalization_is_not_proof_of_correct_execution`
//! and `follower_sync_reopen_independent_floor_and_gap_replay_contract`),
//! `tests/runtime.rs` (four real engines, quorum loss and recovery,
//! equivocation evidence), and `tests/signing.rs` (release gating of native
//! signing on the verified log).

#[cfg(feature = "runtime")]
mod application;
mod block;
mod evidence;
mod execution;
mod finality;
mod settlement;
#[cfg(feature = "runtime")]
mod follower;
#[cfg(feature = "runtime")]
pub mod runtime;
#[cfg(feature = "runtime")]
pub mod sealed_storage;

#[cfg(feature = "runtime")]
pub use application::*;
pub use block::*;
pub use evidence::*;
pub use execution::*;
pub use finality::*;
pub use settlement::*;
#[cfg(feature = "runtime")]
pub use follower::*;
