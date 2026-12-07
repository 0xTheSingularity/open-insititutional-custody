//! Typed Class C D2 command submission on channel 12 (RFC 0003 §5 steps 3-5,
//! §13.2, §15.5): how a gateway that holds no replica proposer gets an
//! authority command ordered.
//!
//! The gateway encodes a [`ProposalRequest`] at the active roster epoch with
//! [`ProposalRequest::encode`] and sends it to one D2 replica; the replica
//! answers with a [`ProposalReply`] carrying the same `request_id`.
//! `oic_service_signer_net::submit::{ProposalClient, ProposalServer}` do both
//! halves over the admitted transport.
//!
//! An accepted reply means only that the replica queued the batch for its own
//! proposals. It is not ordering, finality or authorization: the gateway reads
//! the finalized log to learn the outcome, and every replica re-executes the
//! batch, so a gateway cannot make a replica order anything the transition
//! function refuses.
//!
//! Class C commands cannot enter a public carrier:
//! ```compile_fail
//! use oic_peer_wire::{ProposalRequest, FrameKind, PeerFrameV1, MAX_BODY_LEN};
//! fn broadcast(request: &ProposalRequest) {
//!     PeerFrameV1::encode_public(request, 0, FrameKind::Audit, MAX_BODY_LEN).unwrap();
//! }
//! ```

use crate::{FrameKind, PeerFrameV1, WireError};
use oic_canonical_encoding::from_canonical_bytes;
use oic_domain_types::OicResult;
use oic_replicated_authority::Command;
use serde::{Deserialize, Serialize};

/// One command batch for a D2 replica to propose.
///
/// Build it with the commands in the order they must execute; the replica
/// submits the batch atomically, so a failing command drops the whole batch.
/// The batch must fit `oic_replicated_authority::MAX_COMMANDS` and
/// `MAX_COMMAND_BYTES`, or the replica refuses it with `InvalidRequest`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ProposalRequest {
    /// Propose `commands` as one atomic batch; `request_id` is echoed in the reply.
    Submit { request_id: u64, commands: Vec<Command> },
}

impl ProposalRequest {
    /// The correlation id the reply must echo.
    pub fn request_id(&self) -> u64 {
        match self {
            Self::Submit { request_id, .. } => *request_id,
        }
    }
}

/// The replica's answer to one [`ProposalRequest`].
///
/// `Ok(())` means queued for proposal; `Err` carries a stable code without
/// detail (the replica strips it because it may hold Class C content). A
/// missing reply leaves the outcome unknown: read the finalized log before
/// submitting the same commands again.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposalReply {
    /// The request's correlation id; drop replies that do not match.
    pub request_id: u64,
    /// Queued, or a stable error code without detail.
    pub result: OicResult<ProposalQueued>,
}

/// Admission into one replica's proposal queue, not a commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposalQueued {
    /// How many commands were queued.
    pub commands: u32,
}

macro_rules! framed_body {
    ($($ty:ident),+ $(,)?) => { $(
        impl $ty {
            /// Encode as one Class C channel-12 frame at `roster_epoch`.
            pub fn encode(&self, roster_epoch: u64, max_body_len: usize) -> Result<Vec<u8>, WireError> {
                PeerFrameV1::encode_confidential(self, roster_epoch, FrameKind::AuthorityRpc, max_body_len)
            }

            /// Decode one channel-12 frame; any other epoch, kind, size or
            /// non-canonical body is refused before the body is used.
            pub fn decode(bytes: &[u8], roster_epoch: u64, max_body_len: usize) -> Result<Self, WireError> {
                let frame = PeerFrameV1::decode(bytes, roster_epoch, FrameKind::AuthorityRpc, max_body_len)?;
                from_canonical_bytes(frame.body()).map_err(|_| WireError::InvalidBody)
            }
        }

        impl std::fmt::Debug for $ty {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($ty), "([REDACTED])"))
            }
        }
    )+ };
}

framed_body!(ProposalRequest, ProposalReply);
