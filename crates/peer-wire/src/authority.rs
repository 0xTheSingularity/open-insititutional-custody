//! Typed Class C D1 authority RPC (channel 12, RFC 0003 §13.3).
//!
//! A gateway builds an [`AuthorityRequest`], encodes it with
//! [`AuthorityRequest::encode`] at the active roster epoch, and sends it to the
//! D1 authority node; the authority answers with an [`AuthorityReply`] carrying
//! the same `request_id`. `oic_service_authority_rpc::AuthorityRpcClient` and
//! `AuthorityRpcServer` do both halves, so callers rarely build these by hand.
//! Encoding does not authenticate a peer or authorize a mutation; channel 12
//! admission belongs to the server and transport.

use crate::{FrameKind, PeerFrameV1, WireError};
use oic_authorization_state::{
    CredentialChange, FamilyRecord, IdempotencyKey, RegisteredIntent, ReleaseRequest, ReserveRequest, SignatureObservation,
};
use oic_canonical_encoding::from_canonical_bytes;
use oic_domain_types::*;
use oic_policy_kernel::Decision;
use serde::{Deserialize, Serialize};

/// Class C mutations cannot enter public carriers, even if an operator chooses
/// a public frame kind at the call site.
/// ```compile_fail
/// use oic_peer_wire::{AuthorityRequest, FrameKind, PeerFrameV1, MAX_BODY_LEN};
/// fn broadcast(request: &AuthorityRequest) {
///     PeerFrameV1::encode_public(request, 0, FrameKind::Audit, MAX_BODY_LEN).unwrap();
/// }
/// ```
///
/// Every variant maps to one `oic_authorization_state::Authority` call; the
/// matching [`AuthorityResult`] variant is named on each. The lifecycle variants
/// (`RegisterIntent`, `RecordSignature`, `Observe`, `Family`) let a gateway
/// carry an operation from registration to chain finality without a process
/// on the authority host (RFC 0003 §5 steps 1, 7, 8).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
#[allow(clippy::large_enum_variant)]
pub enum AuthorityRequest {
    /// `Authority::register_intent`; answered by [`AuthorityResult::IntentRegistered`].
    RegisterIntent {
        /// Correlation id the reply echoes.
        request_id: u64,
        /// The intent to register.
        intent: Intent,
        /// The caller's canonical intent hash; the authority recomputes it.
        intent_hash: Hash32,
        /// Idempotency key that makes a retried registration safe.
        key: IdempotencyKey,
    },
    /// `Authority::reserve`; answered by [`AuthorityResult::Reserved`].
    Reserve {
        /// Correlation id the reply echoes.
        request_id: u64,
        /// The reservation, as `Authority::reserve` takes it.
        #[serde(with = "ReserveRequestDef")]
        request: ReserveRequest,
    },
    /// `Authority::release`; answered by [`AuthorityResult::Released`].
    Release {
        /// Correlation id the reply echoes.
        request_id: u64,
        /// The release, as `Authority::release` takes it.
        #[serde(with = "ReleaseRequestDef")]
        request: ReleaseRequest,
    },
    /// `Authority::abort_before_issuance`; answered by [`AuthorityResult::Aborted`].
    AbortBeforeIssuance {
        /// Correlation id the reply echoes.
        request_id: u64,
        /// The reservation to abort.
        reservation_id: ReservationId,
    },
    /// `Authority::change_credential`; answered by
    /// [`AuthorityResult::CredentialChanged`].
    ChangeCredential {
        /// Correlation id the reply echoes.
        request_id: u64,
        /// The credential change.
        proposal: CredentialChange,
        /// Administrator signatures over the change.
        signatures: Vec<CredentialSignature>,
    },
    /// `Authority::approve`; answered by [`AuthorityResult::Approved`].
    Approve {
        /// Correlation id the reply echoes.
        request_id: u64,
        /// The intent the grant approves.
        intent: Intent,
        /// The approver's signed grant.
        grant: ApprovalGrant,
    },
    /// `Authority::record_signature` (`SIGNATURE_OBSERVED`); answered by
    /// [`AuthorityResult::Observed`].
    RecordSignature {
        /// Correlation id the reply echoes.
        request_id: u64,
        /// The reservation whose signature was produced.
        reservation_id: ReservationId,
        /// What was signed.
        observation: SignatureObservation,
    },
    /// `Authority::record_observation` (chain evidence); answered by
    /// [`AuthorityResult::Observed`].
    Observe {
        /// Correlation id the reply echoes.
        request_id: u64,
        /// The operation family observed.
        family_id: OperationFamilyId,
        /// The candidate observed on chain.
        candidate_id: CandidateId,
        /// The chain evidence.
        observation: ChainObservation,
    },
    /// Read-only `Authority::family`; answered by [`AuthorityResult::Family`].
    Family {
        /// Correlation id the reply echoes.
        request_id: u64,
        /// The operation family to read.
        family_id: OperationFamilyId,
    },
}

/// The authority's answer to one [`AuthorityRequest`].
///
/// Decode it with [`AuthorityReply::decode`] and drop it unless `request_id`
/// matches the request you sent. `result` errors carry stable codes only; the
/// server strips details because they might contain Class C content.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityReply {
    /// The request's correlation id; drop replies that do not match.
    pub request_id: u64,
    /// The outcome; errors carry a stable code only.
    pub result: OicResult<AuthorityResult>,
}

/// Successful outcome of one [`AuthorityRequest`]; each request names the one
/// variant a correct server returns, and clients treat any other as a lost reply.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
#[allow(clippy::large_enum_variant)]
pub enum AuthorityResult {
    /// Answer to `Reserve`: the reservation and its signed authority receipt.
    Reserved { reservation: Reservation, receipt: AuthorityReceipt },
    /// Answer to `Release`: the receipt and the issuance record.
    Released { receipt: AuthorityReceipt, issuance: IssuanceRecord },
    /// Answer to `AbortBeforeIssuance`, with the commit sequence of the abort.
    Aborted { commit_sequence: u64 },
    /// Answer to `ChangeCredential`, with the commit sequence of the change.
    CredentialChanged { commit_sequence: u64 },
    /// Answer to `Approve`, with the commit sequence of the recorded approval.
    Approved { commit_sequence: u64 },
    /// Answer to `RegisterIntent`: the registered intent.
    IntentRegistered { registration: RegisteredIntent },
    /// The candidate's lifecycle after a `RecordSignature` or `Observe`.
    Observed { lifecycle: LifecycleState },
    /// Answer to `Family`: the family record.
    Family { family: FamilyRecord },
}

impl AuthorityRequest {
    /// The correlation id the reply must echo.
    pub fn request_id(&self) -> u64 {
        match self {
            Self::RegisterIntent { request_id, .. }
            | Self::RecordSignature { request_id, .. }
            | Self::Observe { request_id, .. }
            | Self::Family { request_id, .. }
            | Self::Reserve { request_id, .. }
            | Self::Release { request_id, .. }
            | Self::AbortBeforeIssuance { request_id, .. }
            | Self::ChangeCredential { request_id, .. }
            | Self::Approve { request_id, .. } => *request_id,
        }
    }
}

macro_rules! framed_body {
    ($($ty:ident),+ $(,)?) => { $(
        impl $ty {
            /// Encode as one Class C channel-12 frame at `roster_epoch`.
            pub fn encode(&self, roster_epoch: u64, max_body_len: usize) -> Result<Vec<u8>, WireError> {
                PeerFrameV1::encode_confidential(self, roster_epoch, FrameKind::AuthorityRpc, max_body_len)
            }

            /// Decode one channel-12 frame; any other epoch, kind, size or non-canonical
            /// body is refused before the body is used.
            pub fn decode(bytes: &[u8], roster_epoch: u64, max_body_len: usize) -> Result<Self, WireError> {
                let frame = PeerFrameV1::decode(bytes, roster_epoch, FrameKind::AuthorityRpc, max_body_len)?;
                from_canonical_bytes(frame.body()).map_err(|_| WireError::InvalidBody)
            }
        }
    )+ };
}

framed_body!(AuthorityRequest, AuthorityReply);

macro_rules! redacted_debug {
    ($($ty:ident),+ $(,)?) => { $(
        impl std::fmt::Debug for $ty {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($ty), "([REDACTED])"))
            }
        }
    )+ };
}

redacted_debug!(AuthorityRequest, AuthorityReply, AuthorityResult);

// Serde remote definitions keep the authority's native requests as the public
// API. Every field is transmitted unchanged; no transport-supplied clock,
// policy bypass, or alternate release operation is introduced.
#[derive(Serialize, Deserialize)]
#[serde(remote = "ReserveRequest", deny_unknown_fields)]
struct ReserveRequestDef {
    family_id: OperationFamilyId,
    candidate_id: CandidateId,
    candidate_revision: u32,
    vault_id: VaultId,
    intent_id: IntentId,
    policy_epoch: Epoch,
    policy_hash: Hash32,
    claims: ResourceClaims,
    grants: Vec<ApprovalGrant>,
    envelope_body_hash: Hash32,
    signer_session_id: SigningSessionId,
    issuance_deadline: UnixSeconds,
    policy_decision: Decision,
    exposure_limits: Vec<(AssetId, ExposureLimit)>,
}

#[derive(Serialize, Deserialize)]
#[serde(remote = "ReleaseRequest", deny_unknown_fields)]
struct ReleaseRequestDef {
    reservation_id: ReservationId,
    reservation_version: u32,
    envelope_body_hash: Hash32,
    signer_session_id: SigningSessionId,
    expected_policy_epoch: Epoch,
    freshness: FreshnessContext,
}
