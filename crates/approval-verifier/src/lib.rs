//! # oic-approval-verifier
//!
//! The library behind the independent approval client (RFC 0001 §4.3, RFC 0002
//! §8). It never trusts text supplied by the management console: it recomputes
//! what a candidate does from the candidate bytes using the pinned chain
//! adapters, recomputes every hash an approval binds to, and only then signs
//! an [`ApprovalGrant`](oic_domain_types::ApprovalGrant) over what the approver actually saw.
//!
//! * `grants` is the shared signing/verification primitive used by the
//!   client, the coordinator, and every signer.
//! * `display` defines the [`ApprovalDisplay`] card and its exact amount and
//!   address formatting.
//! * `client` is the [`IndependentVerifier`] that renders displays from
//!   verified inputs and signs grants only for an unchanged display.
//!
//! ## How to use it
//!
//! 1. Build one [`IndependentVerifier`] with the pinned chain adapters, the
//!    enrolled chain profiles, and the administrator keys and quorum that
//!    activate policies.
//! 2. Collect the [`DisplayInputs`] for an intent (intent, candidate, wallet,
//!    key, vault, asset, destination, policy, evidence) and call
//!    [`IndependentVerifier::render`]. Show the resulting [`ApprovalDisplay`]
//!    (its `Display` impl is a fixed-width ASCII card) and its `warnings`.
//! 3. When the approver confirms, call [`IndependentVerifier::approve`] with
//!    the same display and inputs. It re-renders and signs only if nothing
//!    changed and the decoded recipient is the registry destination.
//! 4. Signers and the coordinator check the grant with [`verify_grant`] or
//!    [`verify_grants`] against the approver roster.
//!
//! `tests/display.rs` walks the whole flow for EVM and Solana
//! (`evm_native_display_and_exact_grant`, `bounded_mode_grants_bind_a_template`)
//! and each refusal (`a34_c15_decoded_recipient_differs_from_registry`,
//! `edited_or_swapped_display_is_refused`, `tampered_evidence_is_unverifiable`,
//! `policy_without_quorum_is_rejected`, `inconsistent_objects_are_scope_mismatches`,
//! `ttl_must_be_positive`). `tests/common/mod.rs` shows how to build a
//! verifier (`verifier()`).

pub mod client;
pub mod display;
pub mod grants;
mod signer_trust;

pub use client::*;
pub use display::*;
pub use grants::*;
pub use signer_trust::*;
