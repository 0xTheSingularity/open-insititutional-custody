//! Bounded peer framing and signer-core participant authentication (RFC 0003).
//!
//! Frame metadata is an untrusted routing hint. Only [`SignedPeerMessage::verify`]
//! authenticates MPC contents. Callers obtain participant keys and generations
//! from an activated roster, and advance round/sequence expectations themselves.
//! Decoding is not authorization, replay tracking, or decryption.
//!
//! ## How to use it
//!
//! * Public (Class P) bodies such as [`Hello`], [`WitnessMessage`], and
//!   [`VerificationReply`]: [`PeerFrameV1::encode_public`], then
//!   [`PeerFrameV1::decode`] and `from_canonical_bytes` on
//!   [`PeerFrameV1::body`].
//! * Confidential (Class C) bodies such as [`SessionControl`],
//!   [`ContentMessage`], [`AuthorityRequest`], [`ProposalRequest`], and
//!   [`VerificationRequest`]: [`PeerFrameV1::encode_confidential`] or the
//!   type's own `encode`/`decode`.
//! * Participant-signed MPC messages (Class S): signer-core calls
//!   [`SignedPeerMessage::sign`] and
//!   [`SignedPeerMessage::encode_point_to_point`]; the receiver calls
//!   [`SignedPeerMessage::decode_point_to_point`] and then
//!   [`SignedPeerMessage::verify`] with an [`ExpectedPeerMessage`] built from
//!   its own roster and session state.
//! * Native D2 consensus bytes: [`ConsensusFrame`].
//! * Optional length hiding for point-to-point frames: [`PaddingProfile`].
//!
//! Every refusal is a [`WireError`] with no payload. `tests/wire.rs` shows
//! each path, for example `participant_signed_point_to_point_roundtrip`,
//! `public_frame_roundtrip_and_strict_version_epoch_kind_length_and_cbor`,
//! `oversize_is_rejected_from_header_before_body_is_present_or_parsed`, and
//! `padding_rejects_mixed_profiles_malformed_envelopes_and_other_carriers`.
//! The examples below show what does not compile.
//!
//! Class S has no general-purpose serialization or public carrier implementation:
//!
//! ```compile_fail
//! use oic_peer_wire::{SignedPeerMessage, PeerFrameV1, FrameKind, MAX_BODY_LEN};
//! fn broadcast(secret: &SignedPeerMessage) {
//!     PeerFrameV1::encode_public(secret, 1, FrameKind::Audit, MAX_BODY_LEN).unwrap();
//! }
//! ```
//! ```compile_fail
//! use oic_peer_wire::{SignedPeerMessage, PeerFrameV1, FrameKind, MAX_BODY_LEN};
//! fn block(secret: &SignedPeerMessage) {
//!     PeerFrameV1::encode_confidential(secret, 1, FrameKind::Content, MAX_BODY_LEN).unwrap();
//! }
//! ```
//! ```compile_fail
//! use oic_peer_wire::SignedPeerMessage;
//! fn resolver(secret: &SignedPeerMessage) {
//!     oic_canonical_encoding::canonical_bytes(secret).unwrap();
//! }
//! ```
//! The allowlist is sealed; external crates cannot mark their own secret wrapper
//! public. There is intentionally no raw-bytes public frame constructor.
//!
//! ```compile_fail
//! use oic_peer_wire::PublicBody;
//! #[derive(serde::Serialize)]
//! struct SmuggledSecret(Vec<u8>);
//! impl PublicBody for SmuggledSecret {}
//! ```
//!
//! Confidential session controls cannot enter a public broadcast/block carrier:
//! ```compile_fail
//! use oic_peer_wire::{SessionControl, PeerFrameV1, FrameKind, MAX_BODY_LEN};
//! fn broadcast(control: &SessionControl) {
//!     PeerFrameV1::encode_public(control, 1, FrameKind::Audit, MAX_BODY_LEN).unwrap();
//! }
//! ```

mod attest;
mod authority;
mod ceremony;
mod consensus;
mod control;
mod frame;
mod message;
mod proposal;
mod witness;

pub use attest::{VERIFICATION_REFUSED, VerificationReply, VerificationRequest};
pub use authority::{AuthorityReply, AuthorityRequest, AuthorityResult};
pub use ceremony::{CGGMP24_CEREMONY_PROTOCOL_VERSION, CEREMONY_OPEN, CEREMONY_PROTOCOL_VERSION, CEREMONY_RESULT, CEREMONY_ROUND1, CEREMONY_ROUND2, CeremonyOpen, CeremonyProcedure, CeremonyResult};
pub use consensus::ConsensusFrame;
pub use control::{ContentMessage, MaterialRefs, RelayedMessage, SessionControl, SessionReply, SessionResult, candidate_hash};
pub use frame::{ConfidentialBody, FrameKind, HEADER_LEN, Hello, MAX_BODY_LEN, PADDING_BUCKETS_V1, PaddingProfile, PeerFrameV1, PublicBody, RosterState, WIRE_VERSION};
pub use message::{ExpectedPeerMessage, MAX_PAYLOAD_LEN, MAX_PROTOCOL_VERSION_LEN, MessageScope, SignedPeerMessage};
pub use proposal::{ProposalQueued, ProposalReply, ProposalRequest};
pub use witness::WitnessMessage;

/// Bounded rejection reasons. Errors never contain payloads or attacker input.
/// Match on the variant to count or log refusals; every variant means the
/// frame or message must be dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    /// The frame, body, or payload is over its limit; checked from the header
    /// before the body is read.
    TooLarge,
    /// The input is shorter than a header, or its length differs from the announced
    /// body length.
    InvalidLength,
    /// The header names a wire version other than [`WIRE_VERSION`].
    UnsupportedVersion,
    /// The header's roster epoch is not the epoch the caller expects.
    UnexpectedEpoch,
    /// The header's frame kind is not the kind the caller expects.
    UnexpectedKind,
    /// The body type or call is not allowed on this frame kind or channel.
    WrongCarrier,
    /// The body is not canonical CBOR of the expected type, or a public body failed
    /// its public-content check.
    InvalidBody,
    /// A padded frame has a bad magic, a non-minimal bucket, or nonzero padding.
    InvalidPadding,
    /// A peer message has an empty, oversized, or non-ASCII identifier or protocol
    /// version.
    InvalidMessage,
    /// The message's institution, environment, or roster is not the expected scope.
    ScopeMismatch,
    /// The message is from another participant than expected.
    SenderMismatch,
    /// The message is broadcast or addressed to another participant.
    RecipientMismatch,
    /// The sender's signer generation is not the expected one.
    GenerationMismatch,
    /// The message belongs to another signing session.
    SessionMismatch,
    /// The message names another key or key epoch.
    KeyMismatch,
    /// The message names another protocol version.
    ProtocolMismatch,
    /// The message is for another protocol round.
    RoundMismatch,
    /// The message has another sequence number (a replay or a gap).
    SequenceMismatch,
    /// The participant signature does not verify under the expected key.
    InvalidSignature,
}

impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "peer wire: {self:?}")
    }
}

impl std::error::Error for WireError {}
