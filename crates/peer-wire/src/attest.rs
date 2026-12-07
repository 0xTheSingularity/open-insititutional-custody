//! Verification attestation exchange (RFC 0003 §5 step 2, §5.1, §13.3).
//!
//! A gateway asks one verifier to evaluate a proposed authorization:
//!
//! 1. Build a [`VerificationRequest`] with the envelope body the coordinator
//!    will reserve and the [`SigningMaterials`] it commits to, then encode it
//!    with [`VerificationRequest::encode`] and send it to the verifier on
//!    channel 10 (`content`).
//! 2. The verifier re-decodes and re-evaluates it with its own pinned adapter
//!    and kernel (`oic_signer::PolicyVerifier`), signs a
//!    [`VerificationAttestation`] with its roster attestation key, and answers
//!    with a [`VerificationReply`] on channel 11 (`attest`).
//! 3. The gateway decodes the reply with [`VerificationReply::decode`], drops it
//!    unless `request_id` matches, and checks the attestation with
//!    `oic_membership::AttestationQuorum` against inputs it derived itself.
//!
//! `oic_service_signer_net::attest` implements both ends over the admitted
//! transport.
//!
//! Carriers. §13.3 lists `VerificationRequest` under `attest`, but the §4.2
//! channel plan admits only verifiers as senders on channel 11, so a gateway
//! cannot send there. The request therefore travels on channel 10, the
//! gateway-to-verifier channel that also carries the content the verifier
//! evaluates, and it carries that content itself: its hashes are those of the
//! spec's request (`intent_hash`, `candidate_id`, revision,
//! `evidence_bundle_hash`, `policy_epoch`), bound by the body. The request is
//! Class C; the reply holds only hashes, identifiers and stable reason codes and
//! is Class P.
//!
//! The request cannot enter a public carrier:
//! ```compile_fail
//! use oic_peer_wire::{VerificationRequest, FrameKind, PeerFrameV1, MAX_BODY_LEN};
//! fn broadcast(request: &VerificationRequest) {
//!     PeerFrameV1::encode_public(request, 0, FrameKind::Attestation, MAX_BODY_LEN).unwrap();
//! }
//! ```

use crate::{FrameKind, PeerFrameV1, WireError};
use oic_canonical_encoding::from_canonical_bytes;
use oic_domain_types::{AuthorizationEnvelopeBody, ErrorCode, OicError, OicResult};
use oic_membership::VerificationAttestation;
use oic_signer::SigningMaterials;
use serde::{Deserialize, Serialize};

/// The only detail a refused [`VerificationReply`] may carry, so a refusal
/// never echoes Class C content onto the public `attest` channel.
pub const VERIFICATION_REFUSED: &str = "verification refused";

/// One gateway request for a verification attestation (Class C, channel 10).
///
/// `body` is the unsigned authorization envelope body the coordinator intends
/// to reserve, including any approval grants already collected, and
/// `materials` are the objects it commits to. The verifier attests to the
/// decision its own kernel reaches for exactly these inputs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationRequest {
    /// Correlation id the reply echoes.
    pub request_id: u64,
    /// The unsigned envelope body the coordinator intends to reserve.
    pub body: AuthorizationEnvelopeBody,
    /// The objects `body` commits to.
    pub materials: SigningMaterials,
}

/// A verifier's answer to one [`VerificationRequest`] (Class P, channel 11).
///
/// `Ok` holds the signed attestation, whatever its decision. `Err` means the
/// verifier refused to attest (the inputs failed a binding check, or the node
/// is not a configured verifier); it carries a stable code and only
/// [`VERIFICATION_REFUSED`] as detail. Build refusals with
/// [`VerificationReply::refused`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationReply {
    /// The request's correlation id; drop replies that do not match.
    pub request_id: u64,
    /// The signed attestation, or a refusal with only [`VERIFICATION_REFUSED`].
    pub result: OicResult<VerificationAttestation>,
}

impl VerificationRequest {
    /// Encode as one Class C channel-10 frame at `roster_epoch`.
    pub fn encode(&self, roster_epoch: u64, max_body_len: usize) -> Result<Vec<u8>, WireError> {
        PeerFrameV1::encode_confidential(self, roster_epoch, FrameKind::Content, max_body_len)
    }

    /// Decode one channel-10 frame; another epoch, kind, size, a non-canonical
    /// body, or a different channel-10 message is refused.
    pub fn decode(bytes: &[u8], roster_epoch: u64, max_body_len: usize) -> Result<Self, WireError> {
        let frame = PeerFrameV1::decode(bytes, roster_epoch, FrameKind::Content, max_body_len)?;
        from_canonical_bytes(frame.body()).map_err(|_| WireError::InvalidBody)
    }
}

impl VerificationReply {
    /// A refusal with `code` and no other detail.
    pub fn refused(request_id: u64, code: ErrorCode) -> Self {
        Self { request_id, result: Err(OicError::new(code, VERIFICATION_REFUSED)) }
    }

    /// Encode as one Class P channel-11 frame at `roster_epoch`. A refusal
    /// whose detail is not [`VERIFICATION_REFUSED`] is `InvalidBody`.
    pub fn encode(&self, roster_epoch: u64, max_body_len: usize) -> Result<Vec<u8>, WireError> {
        PeerFrameV1::encode_public(self, roster_epoch, FrameKind::Attestation, max_body_len)
    }

    /// Decode one channel-11 frame; another epoch, kind, size or a
    /// non-canonical body is refused before the body is used.
    pub fn decode(bytes: &[u8], roster_epoch: u64, max_body_len: usize) -> Result<Self, WireError> {
        let frame = PeerFrameV1::decode(bytes, roster_epoch, FrameKind::Attestation, max_body_len)?;
        from_canonical_bytes(frame.body()).map_err(|_| WireError::InvalidBody)
    }

    pub(crate) fn is_public(&self) -> bool {
        self.result.as_ref().err().is_none_or(|error| error.detail == VERIFICATION_REFUSED)
    }
}

// The request carries confidential candidates and policy.
impl std::fmt::Debug for VerificationRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VerificationRequest([REDACTED])")
    }
}

impl std::fmt::Debug for VerificationReply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerificationReply").field("request_id", &self.request_id).field("ok", &self.result.is_ok()).finish()
    }
}
