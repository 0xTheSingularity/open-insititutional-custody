//! The device's copies of the API's JSON wire types (not audited; never use
//! with real funds).
//!
//! `oic-service-api` and `oic-signer` do not build for `wasm32` (they pull
//! in tokio and the replicated authority's runtime), so this module repeats
//! their serde shapes field for field: [`UserStep`], [`UserReply`],
//! [`UserRoundMessage`], [`PendingUserStep`] from `services/api/src/users.rs`
//! and [`SigningMaterials`] from `crates/signer`. Parse what
//! `GET /v1/users/{root}/sessions` lists with these and post the replies
//! they serialize to `POST /v1/users/{root}/sessions/{session_id}`.
//!
//! Verify: `cargo test -p oic-super-wallet-device --test device wire_types_match_the_api`
use oic_crypto_provider::PeerMessage;
use oic_domain_types::*;
use serde::{Deserialize, Serialize};

/// The objects an envelope commits to, as `oic_signer::SigningMaterials`
/// serializes them. Read it from a [`UserStep::Open`].
///
/// Verify: `cargo test -p oic-super-wallet-device --test device wire_types_match_the_api`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningMaterials {
    /// The intent the envelope's `intent_hash` commits to.
    pub intent: Intent,
    /// The candidate whose bytes are signed.
    pub candidate: Candidate,
    /// The vault the wallet belongs to.
    pub vault: Vault,
    /// The sending chain wallet.
    pub wallet: ChainWallet,
    /// The user key descriptor.
    pub key: KeyDescriptor,
    /// The registered asset.
    pub asset: Asset,
    /// The admin-quorum-signed destination.
    pub destination: CounterpartyDestination,
    /// The admin-quorum-signed policy in force.
    pub policy: PolicyBundle,
    /// The chain evidence the candidate was built from.
    pub evidence: EvidenceBundle,
}

/// A protocol message relayed to or from the device, as the API's
/// `UserRoundMessage` serializes it. Convert with `From<&PeerMessage>` and
/// `Into<PeerMessage>`.
///
/// Verify: `cargo test -p oic-super-wallet-device --test device wire_types_match_the_api`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRoundMessage {
    /// Signing session.
    pub session_id: SigningSessionId,
    /// The network key the session runs under.
    pub key_id: KeyId,
    /// Its epoch.
    pub key_epoch: Epoch,
    /// Sender.
    pub from: ParticipantId,
    /// Sender's signer generation.
    pub from_generation: Epoch,
    /// Recipient, `None` for broadcast.
    pub to: Option<ParticipantId>,
    /// FROST round, 1 or 2.
    pub round: u16,
    /// Sender's sequence number in the session.
    pub sequence: u64,
    /// `frost-ed25519-user/1`.
    pub protocol_version: String,
    /// Backend message bytes.
    pub payload: Bytes,
}

impl From<&PeerMessage> for UserRoundMessage {
    fn from(m: &PeerMessage) -> Self {
        UserRoundMessage {
            session_id: m.session_id.clone(),
            key_id: m.key_id.clone(),
            key_epoch: m.key_epoch,
            from: m.from.clone(),
            from_generation: m.from_generation,
            to: m.to.clone(),
            round: m.round,
            sequence: m.sequence,
            protocol_version: m.protocol_version.clone(),
            payload: m.payload.clone(),
        }
    }
}

impl From<UserRoundMessage> for PeerMessage {
    fn from(m: UserRoundMessage) -> Self {
        PeerMessage {
            session_id: m.session_id,
            key_id: m.key_id,
            key_epoch: m.key_epoch,
            from: m.from,
            from_generation: m.from_generation,
            to: m.to,
            round: m.round,
            sequence: m.sequence,
            protocol_version: m.protocol_version,
            payload: m.payload,
        }
    }
}

/// What the device is asked to do next in one session, as the API's
/// `UserStep` serializes it. Answer `open` with
/// [`crate::DeviceSession::open`] then [`crate::opened_reply`], `release`
/// with [`crate::DeviceSession::release`], `abort` with
/// [`crate::DeviceSession::abort`].
///
/// Verify: `cargo test -p oic-super-wallet-device --test device wire_types_match_the_api`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)] // field for field the API's `UserStep`
pub enum UserStep {
    /// Re-verify the envelope, approve `statement` with the passkey.
    Open {
        /// The reserved envelope to re-verify.
        envelope: AuthorizationEnvelope,
        /// The objects it commits to.
        materials: SigningMaterials,
        /// The coordinator's time.
        now: UnixSeconds,
        /// The passkey challenge the API will check the assertion against.
        statement: Hash32,
    },
    /// Feed `messages` in order, release with the receipt.
    Release {
        /// The validators' round-1 messages and the signing package, in order.
        messages: Vec<UserRoundMessage>,
        /// The authority's release receipt.
        release_receipt: AuthorityReceipt,
        /// The coordinator's time.
        now: UnixSeconds,
    },
    /// Abort the session.
    Abort,
}

/// The device's answer to a [`UserStep`], as the API's `UserReply`
/// serializes it.
///
/// Verify: `cargo test -p oic-super-wallet-device --test device wire_types_match_the_api`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserReply {
    /// Answer to `open`: the round-1 message and the canonical passkey
    /// assertion (`oic_webauthn::encode_assertion`).
    Opened {
        /// The user's round-1 message.
        round1: UserRoundMessage,
        /// The passkey assertion over the step's `statement`.
        assertion: Option<Bytes>,
    },
    /// Answer to `release`: the user's signature share.
    Released {
        /// The user's signature share.
        share: Bytes,
    },
    /// Answer to `open` or `release`: the device refuses.
    Refused {
        /// Why the device refused.
        error: OicError,
    },
    /// Answer to `abort`.
    Aborted,
}

/// The network a backup or escrow is dealt to, as
/// `GET /v1/user-networks/{network_key_id}` returns it (the API's
/// `UserNetwork`). Pass its JSON to the browser's `backup_deal` and
/// `escrow_deal`.
///
/// Verify: `cargo test -p oic-super-wallet-device --test device wire_types_match_the_api`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserNetwork {
    /// The FROST Ed25519 network key.
    pub network_key_id: KeyId,
    /// Its validators.
    pub committee: Vec<ParticipantId>,
    /// Its threshold `t`.
    pub threshold: u16,
    /// Each validator's 32-byte Ed25519 identity key.
    pub validator_identities: std::collections::BTreeMap<ParticipantId, Bytes>,
}

/// One pending step, as `GET /v1/users/{root}/sessions` lists it.
///
/// Verify: `cargo test -p oic-super-wallet-device --test device wire_types_match_the_api`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingUserStep {
    /// The session to answer.
    pub session_id: SigningSessionId,
    /// What the device must do.
    pub step: UserStep,
}
