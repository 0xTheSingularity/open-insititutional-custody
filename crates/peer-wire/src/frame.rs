use crate::{AuthorityReply, AuthorityRequest, ContentMessage, ProposalReply, ProposalRequest, SessionControl, SessionReply, VerificationReply, VerificationRequest, WireError, WitnessMessage};
use oic_canonical_encoding::{canonical_bytes, is_canonical};
use oic_domain_types::{ApprovalGrant, AuthorityReceipt, AuthorizationEnvelope, Candidate, Epoch, EvidenceBundle, Hash32, Intent, IssuanceRecord, KeyDescriptor};
use serde::{Deserialize, Serialize};

/// Version written in every frame header; any other version is
/// [`WireError::UnsupportedVersion`].
pub const WIRE_VERSION: u16 = 1;
/// Fixed big-endian header: version:u16, roster_epoch:u64, kind:u16, body_len:u32.
pub const HEADER_LEN: usize = 16;
/// Absolute body cap; the channel ACL may impose a smaller limit on every call.
pub const MAX_BODY_LEN: usize = 64 * 1024;

/// Complete padded application-frame sizes, excluding the node routing prefix
/// and Commonware encryption/framing. Padding never raises an ACL or wire cap.
pub const PADDING_BUCKETS_V1: [usize; 4] = [1024, 4096, 16384, HEADER_LEN + MAX_BODY_LEN];
const PADDING_MAGIC: &[u8; 8] = b"OIC/PAD\x01";
const PADDING_HEADER_LEN: usize = 12;

/// Explicit local transport profile, not a change to canonical or signed bytes.
/// Enable consistently at both endpoints; no fallback or wire negotiation exists.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PaddingProfile {
    /// Frames travel unpadded (the default).
    #[default]
    Disabled,
    /// Frames are padded to the smallest of [`PADDING_BUCKETS_V1`] that fits.
    FixedBucketsV1,
}

impl PaddingProfile {
    /// Wrap an already encoded frame for one named recipient on channel 10,
    /// 20 or 21 only. Returned MPC bytes remain Class S; this is not a public,
    /// block, broadcast, extension or resolver encoder. `max_wire_len` bounds
    /// the complete padded frame, unlike body limits on the security codecs.
    ///
    /// FixedBucketsV1 uses magic `OIC/PAD\x01`, the original frame length as a
    /// big-endian u32, the unchanged frame, then zeroes to the smallest bucket.
    /// The encrypted transport hides this length header, not bucket membership.
    pub fn encode_point_to_point(
        self,
        frame: Vec<u8>,
        expected_epoch: u64,
        kind: FrameKind,
        max_wire_len: usize,
    ) -> Result<Vec<u8>, WireError> {
        check_padding_kind(kind)?;
        let limit = max_wire_len.min(HEADER_LEN + MAX_BODY_LEN);
        if frame.len() > limit {
            return Err(WireError::TooLarge);
        }
        if self == Self::Disabled {
            reject_padding_marker(&frame)?;
            return Ok(frame);
        }
        // Structural validation only: canonical security-body interpretation and
        // participant authentication remain in their existing reviewed codecs.
        decode_frame(&frame, expected_epoch, kind, MAX_BODY_LEN)?;
        let bucket = padding_bucket(frame.len(), limit)?;
        let mut out = Vec::with_capacity(bucket);
        out.extend_from_slice(PADDING_MAGIC);
        out.extend_from_slice(&(frame.len() as u32).to_be_bytes());
        out.extend_from_slice(&frame);
        out.resize(bucket, 0);
        Ok(out)
    }

    /// Borrow the original frame without allocation, before parsing its body.
    /// Reject mixed profiles, oversized announcements, nonminimal buckets,
    /// truncated frames, nonzero padding and wrong inner version/epoch/kind.
    /// Unpadding does not authenticate a participant or authorize a release.
    pub fn decode_point_to_point(
        self,
        bytes: &[u8],
        expected_epoch: u64,
        kind: FrameKind,
        max_wire_len: usize,
    ) -> Result<&[u8], WireError> {
        check_padding_kind(kind)?;
        let limit = max_wire_len.min(HEADER_LEN + MAX_BODY_LEN);
        if bytes.len() > limit {
            return Err(WireError::TooLarge);
        }
        if self == Self::Disabled {
            reject_padding_marker(bytes)?;
            return Ok(bytes);
        }
        let header = bytes.get(..PADDING_HEADER_LEN).ok_or(WireError::InvalidLength)?;
        if &header[..8] != PADDING_MAGIC {
            return Err(WireError::InvalidPadding);
        }
        let len = u32::from_be_bytes(header[8..12].try_into().unwrap()) as usize;
        // This is checked before any length-derived slice or allocation.
        let bucket = padding_bucket(len, limit)?;
        if bytes.len() != bucket {
            return Err(WireError::InvalidPadding);
        }
        let end = PADDING_HEADER_LEN + len;
        let frame = &bytes[PADDING_HEADER_LEN..end];
        if bytes[end..].iter().any(|byte| *byte != 0) {
            return Err(WireError::InvalidPadding);
        }
        decode_frame(frame, expected_epoch, kind, MAX_BODY_LEN)?;
        Ok(frame)
    }
}

fn check_padding_kind(kind: FrameKind) -> Result<(), WireError> {
    if matches!(kind, FrameKind::Content | FrameKind::MpcSign | FrameKind::MpcCeremony) {
        Ok(())
    } else {
        Err(WireError::WrongCarrier)
    }
}

fn reject_padding_marker(bytes: &[u8]) -> Result<(), WireError> {
    if bytes.starts_with(&PADDING_MAGIC[..7]) {
        Err(WireError::InvalidPadding)
    } else {
        Ok(())
    }
}

fn padding_bucket(frame_len: usize, limit: usize) -> Result<usize, WireError> {
    if frame_len > (HEADER_LEN + MAX_BODY_LEN) - PADDING_HEADER_LEN {
        return Err(WireError::TooLarge);
    }
    if frame_len < HEADER_LEN {
        return Err(WireError::InvalidLength);
    }
    PADDING_BUCKETS_V1.into_iter()
        .find(|bucket| *bucket >= PADDING_HEADER_LEN + frame_len && *bucket <= limit)
        .ok_or(WireError::TooLarge)
}

/// V1 routing kinds. A kind is not a transport channel or proof of admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum FrameKind {
    /// Channel 0: control messages such as [`Hello`].
    Control = 0,
    /// Channel 1: D2 consensus votes (native codec, [`ConsensusFrame`](crate::ConsensusFrame)).
    ConsensusVote = 1,
    /// Channel 2: D2 consensus certificates (native codec).
    ConsensusCertificate = 2,
    /// Channel 3: D2 consensus resolver records (native codec).
    ConsensusResolver = 3,
    /// Channel 4: confidential D2 blocks (native codec).
    MarshalBlock = 4,
    /// Channel 5: confidential D2 block backfill (native codec).
    MarshalBackfill = 5,
    /// Channel 10: Class C content, session controls, verification requests.
    Content = 10,
    /// Channel 11: public verification replies.
    Attestation = 11,
    /// Channel 12: Class C authority RPC and D2 proposals.
    AuthorityRpc = 12,
    /// Channel 20: participant-signed MPC signing messages.
    MpcSign = 20,
    /// Channel 21: participant-signed key ceremony messages.
    MpcCeremony = 21,
    /// Channel 30: public witness messages.
    Audit = 30,
}

impl FrameKind {
    pub(crate) fn is_consensus(self) -> bool {
        matches!(self, Self::ConsensusVote | Self::ConsensusCertificate | Self::ConsensusResolver | Self::MarshalBlock | Self::MarshalBackfill)
    }

    pub(crate) fn is_mpc(self) -> bool {
        matches!(self, Self::MpcSign | Self::MpcCeremony)
    }

    fn is_confidential(self) -> bool {
        matches!(self, Self::Content | Self::AuthorityRpc)
    }
}

mod sealed {
    pub trait Public {
        fn allows_frame(_kind: super::FrameKind) -> bool {
            true
        }
        fn validate_public(&self) -> Result<(), super::WireError> {
            Ok(())
        }
    }
    pub trait Confidential {
        fn allows_frame(kind: super::FrameKind) -> bool;
    }
}

/// Only explicitly reviewed Class P security bodies can use a public carrier.
/// No blanket implementation for `Serialize`, byte strings, or backend frames.
pub trait PublicBody: sealed::Public + Serialize {}
/// Only explicitly reviewed Class C bodies can use content/authority carriers.
pub trait ConfidentialBody: sealed::Confidential + Serialize {}

macro_rules! public_body {
    ($($ty:ty),+ $(,)?) => { $(
        impl sealed::Public for $ty {}
        impl PublicBody for $ty {}
    )+ };
}

macro_rules! confidential_body {
    ($kind:pat => $($ty:ty),+ $(,)?) => { $(
        impl sealed::Confidential for $ty {
            fn allows_frame(kind: FrameKind) -> bool { matches!(kind, $kind) }
        }
        impl ConfidentialBody for $ty {}
    )+ };
}

/// Roster convergence hint; admission still requires admin-signed roster validation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosterState {
    /// The roster epoch the node runs.
    pub roster_epoch: u64,
    /// That roster's hash.
    pub roster_hash: Hash32,
}

/// Control-channel `Hello` (RFC 0003 §13.3): the roster a node runs plus the
/// signer instance generation and verifier build it measured for itself.
///
/// Use: the transport encodes one with [`PeerFrameV1::encode_public`] on
/// [`FrameKind::Control`] and sends it to every admitted peer once a second.
/// A receiver accepts a peer's `Hello` only when the epoch and hash equal its
/// own roster, `generation` equals the roster's `signer_instance_generation`
/// for that peer, and `build_hash` is one of that peer's
/// `approved_build_hashes` (or [`Hash32::ZERO`] for a node with no verifier
/// role). Anything else leaves the peer unconverged, so no data channel
/// opens to a stale generation or an unlisted build. See
/// `crates/node/tests/sockets.rs::hello_with_stale_generation_or_unlisted_build_never_converges`.
///
/// ```
/// use oic_domain_types::{Epoch, Hash32};
/// use oic_peer_wire::{FrameKind, Hello, PeerFrameV1};
/// let hello = Hello { roster_epoch: 0, roster_hash: Hash32([7; 32]), generation: Epoch(1), build_hash: Hash32([9; 32]) };
/// let frame = PeerFrameV1::encode_public(&hello, 0, FrameKind::Control, 256).unwrap();
/// let decoded = PeerFrameV1::decode(&frame, 0, FrameKind::Control, 256).unwrap();
/// assert_eq!(oic_canonical_encoding::from_canonical_bytes::<Hello>(decoded.body()).unwrap(), hello);
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    /// The roster epoch the sender runs.
    pub roster_epoch: u64,
    /// That roster's hash.
    pub roster_hash: Hash32,
    /// The sender's signer instance generation.
    pub generation: Epoch,
    /// The sender's measured verifier build, or zero without a verifier role.
    pub build_hash: Hash32,
}

public_body!(RosterState, Hello, KeyDescriptor, AuthorityReceipt, IssuanceRecord);
impl sealed::Public for WitnessMessage {
    fn allows_frame(kind: FrameKind) -> bool {
        kind == FrameKind::Audit
    }
    fn validate_public(&self) -> Result<(), WireError> {
        WitnessMessage::validate_public(self).map_err(|_| WireError::InvalidBody)
    }
}
impl PublicBody for WitnessMessage {}

confidential_body!(FrameKind::Content | FrameKind::AuthorityRpc =>
    Intent,
    Candidate,
    EvidenceBundle,
    ApprovalGrant,
    AuthorizationEnvelope,
    SessionControl,
    SessionReply,
    ContentMessage
);
confidential_body!(FrameKind::AuthorityRpc => AuthorityRequest, AuthorityReply, ProposalRequest, ProposalReply);
confidential_body!(FrameKind::Content => VerificationRequest);
impl sealed::Public for VerificationReply {
    fn allows_frame(kind: FrameKind) -> bool {
        kind == FrameKind::Attestation
    }
    fn validate_public(&self) -> Result<(), WireError> {
        if self.is_public() { Ok(()) } else { Err(WireError::InvalidBody) }
    }
}
impl PublicBody for VerificationReply {}

/// Borrowed Class P/C frame. Decode checks all header expectations before CBOR
/// parsing; body bytes are borrowed, never copied according to a declared length.
/// Debug is redacted because a decoded frame may contain confidential records.
pub struct PeerFrameV1<'a> {
    /// Always [`WIRE_VERSION`].
    pub wire_version: u16,
    /// The roster epoch the frame was checked against.
    pub roster_epoch: u64,
    /// The frame kind the frame was checked against.
    pub kind: FrameKind,
    body: &'a [u8],
}

impl std::fmt::Debug for PeerFrameV1<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PeerFrameV1([REDACTED])")
    }
}

impl<'a> PeerFrameV1<'a> {
    /// The canonical body bytes; decode them with `from_canonical_bytes`.
    pub fn body(&self) -> &'a [u8] {
        self.body
    }

    /// Decode one complete frame; concatenated frames and trailing data fail.
    /// Native consensus and MPC frames require their separate reviewed codecs.
    pub fn decode(bytes: &'a [u8], expected_epoch: u64, expected_kind: FrameKind, max_body_len: usize) -> Result<Self, WireError> {
        if expected_kind.is_mpc() || expected_kind.is_consensus() {
            return Err(WireError::WrongCarrier);
        }
        let body = decode_frame(bytes, expected_epoch, expected_kind, max_body_len)?;
        if !is_canonical(body) {
            return Err(WireError::InvalidBody);
        }
        Ok(Self { wire_version: WIRE_VERSION, roster_epoch: expected_epoch, kind: expected_kind, body })
    }

    /// Encode a reviewed Class P body on a public frame kind. A confidential, MPC,
    /// or consensus kind, or a kind the body type is not allowed on, is
    /// [`WireError::WrongCarrier`]; an oversized body is [`WireError::TooLarge`].
    /// See `public_frame_roundtrip_and_strict_version_epoch_kind_length_and_cbor`.
    pub fn encode_public<T: PublicBody>(body: &T, roster_epoch: u64, kind: FrameKind, max_body_len: usize) -> Result<Vec<u8>, WireError> {
        if kind.is_mpc() || kind.is_consensus() || kind.is_confidential() || !T::allows_frame(kind) {
            return Err(WireError::WrongCarrier);
        }
        body.validate_public()?;
        encode_security_body(body, roster_epoch, kind, max_body_len)
    }

    /// Encode a reviewed Class C body on `Content` or `AuthorityRpc`. Any other
    /// kind is [`WireError::WrongCarrier`]. See
    /// `confidential_session_controls_and_replies_roundtrip_without_protocol_frames`.
    pub fn encode_confidential<T: ConfidentialBody>(body: &T, roster_epoch: u64, kind: FrameKind, max_body_len: usize) -> Result<Vec<u8>, WireError> {
        if kind.is_consensus() || !kind.is_confidential() || !T::allows_frame(kind) {
            return Err(WireError::WrongCarrier);
        }
        encode_security_body(body, roster_epoch, kind, max_body_len)
    }
}

fn encode_security_body<T: Serialize>(body: &T, roster_epoch: u64, kind: FrameKind, max_body_len: usize) -> Result<Vec<u8>, WireError> {
    let body = canonical_bytes(body).map_err(|_| WireError::InvalidBody)?;
    if body.len() > max_body_len.min(MAX_BODY_LEN) {
        return Err(WireError::TooLarge);
    }
    // The shared canonical profile also bounds depth and aggregate item count.
    if !is_canonical(&body) {
        return Err(WireError::InvalidBody);
    }
    encode_frame(&body, roster_epoch, kind, max_body_len)
}

pub(crate) fn encode_frame(body: &[u8], roster_epoch: u64, kind: FrameKind, max_body_len: usize) -> Result<Vec<u8>, WireError> {
    if body.len() > max_body_len.min(MAX_BODY_LEN) {
        return Err(WireError::TooLarge);
    }
    let mut out = Vec::with_capacity(HEADER_LEN + body.len());
    out.extend_from_slice(&WIRE_VERSION.to_be_bytes());
    out.extend_from_slice(&roster_epoch.to_be_bytes());
    out.extend_from_slice(&(kind as u16).to_be_bytes());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

pub(crate) fn decode_frame(bytes: &[u8], expected_epoch: u64, expected_kind: FrameKind, max_body_len: usize) -> Result<&[u8], WireError> {
    let limit = max_body_len.min(MAX_BODY_LEN);
    if bytes.len() > HEADER_LEN + limit {
        return Err(WireError::TooLarge);
    }
    let header = bytes.get(..HEADER_LEN).ok_or(WireError::InvalidLength)?;
    if u16::from_be_bytes(header[0..2].try_into().unwrap()) != WIRE_VERSION {
        return Err(WireError::UnsupportedVersion);
    }
    if u64::from_be_bytes(header[2..10].try_into().unwrap()) != expected_epoch {
        return Err(WireError::UnexpectedEpoch);
    }
    if u16::from_be_bytes(header[10..12].try_into().unwrap()) != expected_kind as u16 {
        return Err(WireError::UnexpectedKind);
    }
    let len = u32::from_be_bytes(header[12..16].try_into().unwrap()) as usize;
    // Inspect the announced length before accessing, copying, or decoding body.
    if len > limit {
        return Err(WireError::TooLarge);
    }
    if bytes.len() - HEADER_LEN != len {
        return Err(WireError::InvalidLength);
    }
    Ok(&bytes[HEADER_LEN..])
}
