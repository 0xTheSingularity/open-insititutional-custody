//! # oic-domain-types
//!
//! Chain-neutral security objects for Open Institutional Custody (RFC 0001 §3).
//!
//! This crate deliberately has no cryptography and no I/O. It defines the
//! *shape* of every object that crosses a trust boundary; canonical bytes and
//! hashes are produced by `oic-canonical-encoding`, and every chain-specific
//! meaning is owned by a pinned adapter crate.
//!
//! ## How to use it
//!
//! Depend on this crate for the types and on `oic-canonical-encoding` for
//! their bytes and hashes. Build identifiers from untrusted input with
//! `new`, which refuses empty, oversized, or non-printable ids; `unchecked`
//! is for literals in tests. Keep amounts in [`Amount`] base units and add
//! them with the checked methods. In JSON, an `Amount` is a canonical decimal
//! string and hashes and byte strings are hex; anything else is refused when
//! decoding.
//!
//! ```
//! use oic_domain_types::*;
//!
//! assert!(VaultId::new("vault-ops").is_some());
//! assert!(VaultId::new("has space").is_none());
//!
//! let a: Amount = serde_json::from_str("\"1000\"").unwrap();
//! assert_eq!(serde_json::to_string(&a).unwrap(), "\"1000\"");
//! assert!(serde_json::from_str::<Amount>("\"01000\"").is_err()); // leading zero
//! assert!(serde_json::from_str::<Amount>("1000").is_err()); // not a string
//! assert_eq!(a.checked_sub(Amount(1001)), None);
//!
//! let h = Hash32::from_hex(&format!("0x{}", "ab".repeat(32))).unwrap();
//! assert_eq!(h.to_hex(), "ab".repeat(32));
//! assert!(Bytes::new(vec![0; MAX_BYTES_LEN + 1]).is_none());
//!
//! let e = OicError::policy_denied("destination not allowed");
//! assert_eq!(e.code, ErrorCode::PolicyDenied);
//! assert_eq!(e.to_string(), "PolicyDenied: destination not allowed");
//! ```
//!
//! The modules: [`ids`] (typed identifiers), [`primitives`] (amounts,
//! hashes, bytes, time, keys), [`objects`] (the authorization path from
//! intent to envelope), [`operations`] (deposits, journal, reconciliation,
//! workflows, events), and [`errors`].

pub mod errors;
pub mod ids;
pub mod objects;
pub mod operations;
pub mod primitives;

pub use errors::*;
pub use ids::*;
pub use objects::*;
pub use operations::*;
pub use primitives::*;

/// Domain-separation tags for internal commitments (§3.2). These are never
/// chain-native signing domains.
///
/// How to use it: pass the tag for the object you hash to
/// `oic_canonical_encoding::domain_hash(domains::INTENT, &intent)`, which
/// computes `SHA256(tag || CanonicalEncode(value))`. Never reuse a tag for
/// another object type; bump the version suffix when the encoded shape
/// changes.
pub mod domains {
    /// v2 added the asset/wallet/vault/key-descriptor commitments; a v1
    /// envelope no longer decodes or verifies (fail closed, no dual window).
    pub const AUTHORIZATION: &str = "OIC/AUTHORIZATION/v2";
    /// Enrolled asset record committed by the authorization envelope.
    pub const ASSET: &str = "OIC/ASSET/v1";
    /// Enrolled chain wallet record committed by the authorization envelope.
    pub const CHAIN_WALLET: &str = "OIC/CHAIN_WALLET/v1";
    /// Enrolled vault record committed by the authorization envelope.
    pub const VAULT: &str = "OIC/VAULT/v1";
    /// Admin-quorum enrollment manifest of the asset, wallet, vault, and key
    /// descriptor hashes a signer accepts.
    pub const MATERIAL_ENROLLMENT: &str = "OIC/MATERIAL_ENROLLMENT/v1";
    /// Admin-quorum signer trust configuration: governance (authority key,
    /// approvers), accepted verifier builds, chain profiles, and the
    /// privilege-expansion delay (`oic_signer::signer_trust_hash`). v2 added
    /// the governance; v3 moved its admin keys and quorum to the shared
    /// admin roster (`ADMIN_ROSTER`).
    pub const SIGNER_TRUST: &str = "OIC/SIGNER_TRUST/v3";
    /// The institution's administrative roster, shared by the D1 authority
    /// and every signer (`oic_policy_kernel::admin_roster_hash`).
    pub const ADMIN_ROSTER: &str = "OIC/ADMIN_ROSTER/v1";
    /// Business intent (`oic_policy_kernel::intent_hash`).
    pub const INTENT: &str = "OIC/INTENT/v1";
    /// Exact unsigned candidate.
    pub const CANDIDATE: &str = "OIC/CANDIDATE/v1";
    /// Decoded operation (`oic_adapter_api::decoded_operation_hash`).
    pub const DECODED_OPERATION: &str = "OIC/DECODED_OPERATION/v1";
    /// Evidence bundle (`oic_adapter_api::evidence_hash`).
    pub const EVIDENCE: &str = "OIC/EVIDENCE/v1";
    /// An enrolled evidence source's attestation over a bundle's content
    /// (`oic_adapter_api::evidence_attestation_hash`).
    pub const EVIDENCE_ATTESTATION: &str = "OIC/EVIDENCE_ATTESTATION/v1";
    /// Policy bundle without signatures (`oic_policy_kernel::policy_hash`).
    pub const POLICY: &str = "OIC/POLICY/v1";
    /// Approval grant body (`oic_policy_kernel::grant_signing_hash`).
    pub const APPROVAL: &str = "OIC/APPROVAL/v1";
    /// What an approver was shown (`oic_policy_kernel::preview_hash`).
    pub const PREVIEW: &str = "OIC/PREVIEW/v1";
    /// Authority receipt body (`oic_authorization_state::receipt_hash`).
    pub const AUTHORITY_RECEIPT: &str = "OIC/AUTHORITY_RECEIPT/v1";
    /// Reserved resource claims that an authority receipt commits to.
    pub const RESOURCE_CLAIMS: &str = "OIC/RESOURCE_CLAIMS/v1";
    /// Enrolled chain profile (`ChainProfile::hash` in `oic_adapter_api`).
    pub const CHAIN_PROFILE: &str = "OIC/CHAIN_PROFILE/v1";
    /// Audit event body (`oic_audit` `event_hash`).
    pub const AUDIT: &str = "OIC/AUDIT/v1";
    /// Enrolled key descriptor (`oic_policy_kernel::key_descriptor_hash`).
    pub const KEY_DESCRIPTOR: &str = "OIC/KEY_DESCRIPTOR/v1";
    /// Public key with its scheme (`oic_signer::public_key_hash`), committed
    /// as `public_key_hash` in the envelope.
    pub const PUBLIC_KEY: &str = "OIC/PUBLIC_KEY/v1";
    /// Administrative configuration changes, such as freeze records and
    /// wallet-enrollment proposals.
    pub const CONFIG_PROPOSAL: &str = "OIC/CONFIG_PROPOSAL/v1";
    /// Signed counterparty destination record (address-book entry, RFC 0002 §8).
    pub const DESTINATION: &str = "OIC/DESTINATION/v1";
    /// Per-asset movement journal entries (RFC 0002 §6).
    pub const JOURNAL: &str = "OIC/JOURNAL/v1";
    /// Observed inbound/outbound chain movements (RFC 0002 §4).
    pub const OBSERVED_MOVEMENT: &str = "OIC/OBSERVED_MOVEMENT/v1";
    /// Reconciliation checkpoints (RFC 0002 §6).
    pub const RECONCILIATION: &str = "OIC/RECONCILIATION/v1";
    /// Workflow trigger identity (RFC 0002 §5 durable deduplication).
    pub const WORKFLOW_TRIGGER: &str = "OIC/WORKFLOW_TRIGGER/v1";
    /// Webhook event signing (RFC 0001 §13.4).
    pub const WEBHOOK: &str = "OIC/WEBHOOK/v1";
    /// Signer instance fencing token (`oic_signer`).
    pub const SIGNER_FENCE: &str = "OIC/SIGNER_FENCE/v1";
    /// Signed network roster (`oic_membership`).
    pub const NETWORK_ROSTER: &str = "OIC/NETWORK_ROSTER/v1";
    /// Verifier attestation over a verification result (`oic_membership`).
    pub const VERIFY_ATTESTATION: &str = "OIC/VERIFY_ATTESTATION/v1";
    /// Authenticated peer message (`oic_peer_wire`).
    pub const PEER_MESSAGE: &str = "OIC/PEER_MESSAGE/v1";
    /// Replicated authority block (`oic_replicated_authority`).
    pub const AUTHORITY_BLOCK: &str = "OIC/AUTHORITY_BLOCK/v1";
    /// Peer-to-peer namespace of a roster (`SignedRoster::namespace` in `oic_membership`).
    pub const P2P: &str = "OIC/P2P/v1";
}
