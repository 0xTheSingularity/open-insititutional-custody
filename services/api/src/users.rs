//! Super wallet users over the HTTP API (FROST Ed25519). Not audited; never
//! use with real funds.
//!
//! How to use it:
//!
//! 1. Build a [`UserDesk`] over the API store and a [`UserRegistry`] that
//!    forwards a registration to every validator of the network key. Give
//!    the same `Arc` to the coordinator
//!    (`SigningCoordinator::with_user_endpoints`) and to [`Api::users`].
//! 2. `POST /v1/users` ([`Api::enroll_user`], manage_users or administer on every vault)
//!    with `{ network_key_id, registration }`: the user's `A_u` and its
//!    Schnorr proof of knowledge bound to `root_id`
//!    (`UserShareKey::register`). The proof is checked before any validator
//!    is called; every validator must return the same view. The reply holds
//!    the user key descriptor `sw-user-key/ed25519_pure/<root>`: enroll a
//!    wallet at its `X_u` with `POST /v1/vaults/{id}/wallets`, and put
//!    `sw-user:<root>` in the key's participant set after at least `t`
//!    validators.
//! 3. `POST /v1/users/{root}/passkeys` ([`Api::register_passkey`],
//!    manage_users or administer on every vault) with the user's P-256 passkey (SEC1 key, RP
//!    id, exact origins), checked with `oic-webauthn`. It cannot be replaced.
//! 4. Submit the intent as usual (`POST /v1/intents/{id}/submit`). The API
//!    never holds `a_u`: the user party is relayed to the user's device. While
//!    submit runs, the device polls `GET /v1/users/{root}/sessions` and
//!    answers each step with `POST /v1/users/{root}/sessions/{session_id}`
//!    ([`UserReply`]), using a bearer with `submit` on the wallet's vault:
//!    - `open`: the device runs the user side (for example a
//!      `UserSignerEndpoint` holding its `FrostEd25519UserSigner`) and
//!      answers with its round-1 message and a passkey assertion whose
//!      challenge is the step's `statement`
//!      (`user_session_approval_hash` of the session id, network key, user
//!      party, payload and validators, which the API computes itself). The
//!      API verifies the assertion with `oic-webauthn` against the
//!      registered passkey and refuses the job (`InvalidSignature`, before
//!      release, so nothing is issued) when it is missing or wrong.
//!    - `release`: after the authority's release, the device gets the
//!      validators' round-1 messages, the signing package and the release
//!      receipt, and answers with its signature share.
//!    - `abort`: the job ended before release; answer `aborted`.
//!
//! An unanswered step times out after the desk's `reply_timeout`
//! (`ApprovalRequired`). Validators aggregate user sessions, so list them
//! before the user party.
//!
//! The rest of the lifecycle (manage_users or administer on every vault; each returns the
//! validators' common `UserKeyView`, forwarded with [`UserRegistry::call`]
//! and timed by the API clock): deals travel sealed to each validator's
//! identity key (`UserDeal::seal`; the keys are `validator_identities` in
//! `GET /v1/users/{root}`, or `GET /v1/user-networks/{key}` before
//! enrollment), so the API never holds a plaintext share.
//!
//! - `POST /v1/users` may carry a sealed `backup` and `escrow` deal.
//! - `POST /v1/users/{root}/rotations` `{deal}`, `.../rotations/complete`
//!   `{}`, `.../rotations/cancel` `{signature}`, and
//!   `.../network-delegation` `{deal}` (refused until validator-only
//!   signing is wired).
//! - `POST /v1/users/{root}/passkeys` with `signature` replaces the approval
//!   passkey after a rotation or recovery.
//! - `POST /v1/users/{root}/recoveries` `{proof}`, `.../recoveries/cancel`
//!   `{signature}`, `.../recoveries/complete` `{mask}`.
//! - `POST /v1/users/{root}/escrow/requests` `{signature}`,
//!   `.../escrow/requests/cancel` `{signature}`,
//!   `.../escrow/requests/complete` `{}`, `.../escrow/withdraw`
//!   `{signature}`.
//! - `POST /v1/users/{root}/agent` `{capability, signature}` and
//!   `.../agent/change` `{change, signature}`.
//!
//! Each held rotation and each backup or escrow recovery request, and the
//! cancel or completion that ends it, appends a signed `user.*` event
//! (`UserDelayEvent`: root id, attempt, `ready_at`) to `GET /v1/events`.
//!
//! Verify: `cargo test -p oic-service-api --test http_flow user_key`
use crate::{missing, Api, ApiStore, ApiCredential, Scope};
use oic_authorization_state::AuthorityStore;
use oic_crypto_provider::{
    is_user_participant, user_key_descriptor, user_key_network, user_participant_id, user_session_approval_hash, AgentCapability, AgentCapabilityChange,
    NativeNonceSlot, PeerMessage, ProtocolStep, RootId, UserKeyId, UserParty,
};
use oic_crypto_provider_frost_ed25519::user_share::{
    verify_approval_passkey, PasskeyApprover, SealedBackupDeal, SealedEscrowDeal, SealedUserDeal, UserDealKind, UserKeyView,
    UserRegistration,
};
use oic_crypto_provider_frost_ed25519::FrostEd25519Provider;
use oic_domain_types::*;
use oic_service_coordinator::{SignerEndpoint, UserEndpoints};
use oic_signer::SigningMaterials;
use parking_lot::{Condvar, Mutex};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Store kind of an [`EnrolledUser`] record, keyed by root id hex.
const USER_KIND: &str = "sw-user";
/// Messages a relayed session buffers before release (a `t`-of-16 session
/// sends at most 16 round-1 messages and one signing package).
const MAX_BUFFERED: usize = 64;

/// Forwards a user's registration to the validators of a network key.
///
/// Implement it on the channel the deployment uses to reach its
/// validators: call `FrostEd25519Provider::register_user` on each and
/// return every view (then the validators load the user key with
/// `Signer::load_user_key`). The API has already checked the proof; each
/// validator checks it again.
///
/// Verify: `cargo test -p oic-service-api --test http_flow user_key`
pub trait UserRegistry: Send + Sync {
    /// Register `registration` under `network_key_id` with every validator;
    /// return each validator's view.
    fn register(&self, network_key_id: &KeyId, registration: &UserRegistration) -> OicResult<Vec<UserKeyView>>;

    /// Run `call` on every validator of `network_key_id` and return each
    /// validator's view, in the same order every time.
    ///
    /// How to implement it: on each validator, `call.apply(provider,
    /// network_key_id)`; after a [`UserCall::Register`] also load the user
    /// key (`Signer::load_user_key`), as [`Self::register`] does. Stop at
    /// the first refusal and return it. The default refuses every call
    /// (`UnsupportedCapability`), so the lifecycle routes answer 400.
    ///
    /// Verify: `cargo test -p oic-service-api --test http_flow user_key`
    fn call(&self, network_key_id: &KeyId, call: &UserCall) -> OicResult<Vec<UserKeyView>> {
        let _ = (network_key_id, call);
        Err(OicError::unsupported("this user registry does not forward lifecycle calls"))
    }

    /// The 32-byte Ed25519 identity public key of every validator of
    /// `network_key_id` (`FrostEd25519Provider::identity_public_key`), the
    /// keys a device seals deals to. The default refuses
    /// (`UnsupportedCapability`).
    ///
    /// Verify: `cargo test -p oic-service-api --test http_flow user_key`
    fn validator_identities(&self, network_key_id: &KeyId) -> OicResult<BTreeMap<ParticipantId, [u8; 32]>> {
        let _ = network_key_id;
        Err(OicError::unsupported("this user registry does not list validator identities"))
    }
}

/// One super wallet lifecycle step the API forwards to every validator with
/// [`UserRegistry::call`] (not audited; never use with real funds). The API
/// builds it from a route body and its own clock (`now`, Unix seconds);
/// deals arrive sealed to each validator, so no plaintext share passes
/// through the API.
///
/// How to use it in a registry: [`UserCall::apply`] runs it on one
/// validator's provider.
///
/// Verify: `cargo test -p oic-service-api --test http_flow user_key`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserCall {
    /// `register_user_with_sealed_recovery` (`POST /v1/users` with a backup or escrow).
    Register { registration: UserRegistration, escrow: Option<SealedEscrowDeal>, backup: Option<SealedBackupDeal> },
    /// `user_view` (`GET /v1/users/{root}`).
    View { root_id: RootId },
    /// `accept_sealed_user_deal_at` (rotation or network delegation).
    AcceptDeal { deal: SealedUserDeal, now: u64 },
    /// `complete_user_rotation`.
    CompleteRotation { root_id: RootId, now: u64 },
    /// `cancel_user_rotation`.
    CancelRotation { root_id: RootId, signature: Bytes },
    /// `request_backup_recovery`.
    RequestBackupRecovery { root_id: RootId, proof: Bytes, now: u64 },
    /// `cancel_backup_recovery`.
    CancelBackupRecovery { root_id: RootId, signature: Bytes },
    /// `complete_backup_recovery`.
    CompleteBackupRecovery { root_id: RootId, mask: Bytes, now: u64 },
    /// `request_escrow_recovery`.
    RequestEscrowRecovery { root_id: RootId, signature: Bytes, now: u64 },
    /// `cancel_escrow_recovery`.
    CancelEscrowRecovery { root_id: RootId, signature: Bytes },
    /// `complete_escrow_recovery`.
    CompleteEscrowRecovery { root_id: RootId, now: u64 },
    /// `withdraw_escrow_consent`.
    WithdrawEscrow { root_id: RootId, signature: Bytes },
    /// `grant_agent_capability`, then `user_view`.
    GrantAgent { root_id: RootId, capability: AgentCapability, signature: Bytes },
    /// `change_agent_capability`.
    ChangeAgent { root_id: RootId, change: AgentCapabilityChange, signature: Bytes },
}

impl UserCall {
    /// The root id the call is about.
    ///
    /// Verify: `cargo test -p oic-service-api --test http_flow user_key`
    pub fn root_id(&self) -> RootId {
        match self {
            UserCall::Register { registration, .. } => registration.root_id,
            UserCall::AcceptDeal { deal, .. } => deal.public.root_id,
            UserCall::View { root_id }
            | UserCall::CompleteRotation { root_id, .. }
            | UserCall::CancelRotation { root_id, .. }
            | UserCall::RequestBackupRecovery { root_id, .. }
            | UserCall::CancelBackupRecovery { root_id, .. }
            | UserCall::CompleteBackupRecovery { root_id, .. }
            | UserCall::RequestEscrowRecovery { root_id, .. }
            | UserCall::CancelEscrowRecovery { root_id, .. }
            | UserCall::CompleteEscrowRecovery { root_id, .. }
            | UserCall::WithdrawEscrow { root_id, .. }
            | UserCall::GrantAgent { root_id, .. }
            | UserCall::ChangeAgent { root_id, .. } => *root_id,
        }
    }

    /// Run the call on one validator's provider under `network_key_id` and
    /// return its view. Refusals are the provider method's own; a mask that
    /// is not 32 bytes is `InvalidRequest`.
    ///
    /// Verify: `cargo test -p oic-service-api --test http_flow user_key`
    pub fn apply(&self, provider: &FrostEd25519Provider, network_key_id: &KeyId) -> OicResult<UserKeyView> {
        let k = network_key_id;
        match self {
            UserCall::Register { registration, escrow, backup } => provider.register_user_with_sealed_recovery(k, registration, escrow.as_ref(), backup.as_ref()),
            UserCall::View { root_id } => provider.user_view(k, root_id),
            UserCall::AcceptDeal { deal, now } => provider.accept_sealed_user_deal_at(k, deal, *now),
            UserCall::CompleteRotation { root_id, now } => provider.complete_user_rotation(k, root_id, *now),
            UserCall::CancelRotation { root_id, signature } => provider.cancel_user_rotation(k, root_id, signature),
            UserCall::RequestBackupRecovery { root_id, proof, now } => provider.request_backup_recovery(k, root_id, proof, *now),
            UserCall::CancelBackupRecovery { root_id, signature } => provider.cancel_backup_recovery(k, root_id, signature),
            UserCall::CompleteBackupRecovery { root_id, mask, now } => {
                let mask: [u8; 32] = mask.as_slice().try_into().map_err(|_| OicError::invalid_request("the backup mask is 32 bytes"))?;
                provider.complete_backup_recovery(k, root_id, &mask, *now)
            }
            UserCall::RequestEscrowRecovery { root_id, signature, now } => provider.request_escrow_recovery(k, root_id, signature, *now),
            UserCall::CancelEscrowRecovery { root_id, signature } => provider.cancel_escrow_recovery(k, root_id, signature),
            UserCall::CompleteEscrowRecovery { root_id, now } => provider.complete_escrow_recovery(k, root_id, *now),
            UserCall::WithdrawEscrow { root_id, signature } => provider.withdraw_escrow_consent(k, root_id, signature),
            UserCall::GrantAgent { root_id, capability, signature } => {
                provider.grant_agent_capability(k, root_id, capability, signature)?;
                provider.user_view(k, root_id)
            }
            UserCall::ChangeAgent { root_id, change, signature } => provider.change_agent_capability(k, root_id, change, signature),
        }
    }
}

/// Body of `POST /v1/users`: send it with a `manage_users` (or administer) bearer after the
/// user ran `UserShareKey::register`.
///
/// Verify: `cargo test -p oic-service-api --test http_flow user_key`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserEnrollmentRequest {
    /// The FROST Ed25519 network key the user key is built on.
    pub network_key_id: KeyId,
    /// `A_u` and its proof of knowledge bound to the root id.
    pub registration: UserRegistration,
    /// Optional backup factor, dealt with `UserShareKey::backup_deal` and
    /// sealed with `BackupDeal::seal`; enrollment is its only chance.
    #[serde(default)]
    pub backup: Option<SealedBackupDeal>,
    /// Optional company escrow, dealt with `UserShareKey::escrow_deal` and
    /// sealed with `EscrowDeal::seal`; enrollment is its only chance.
    #[serde(default)]
    pub escrow: Option<SealedEscrowDeal>,
}

/// Body of `POST /v1/users/{root}/passkeys`: the passkey that approves each
/// user-side session. Send the public key from the passkey's registration.
/// To replace a registered passkey after a rotation or recovery, add
/// `signature` from `UserShareKey::sign_approval_passkey` by the current
/// share over the current view and `public_key_sec1`.
///
/// Verify: `cargo test -p oic-service-api --test http_flow user_key`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeyRegistration {
    /// P-256 public key, SEC1 encoded.
    pub public_key_sec1: Bytes,
    /// WebAuthn relying party id.
    pub rp_id: String,
    /// Exact origins an assertion may come from.
    pub allowed_origins: Vec<String>,
    /// Only to replace a registered passkey: the current share's
    /// `sign_approval_passkey` signature over `public_key_sec1`. Never stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<Bytes>,
}

impl PasskeyRegistration {
    fn approver(&self) -> OicResult<PasskeyApprover> {
        PasskeyApprover::new(self.public_key_sec1.0.clone(), self.rp_id.clone(), self.allowed_origins.clone())
    }
}

/// A user enrolled over the API, as `GET /v1/users/{root}` returns it. Use
/// `key` to enroll the user's wallet and `view` to build the device's
/// `FrostEd25519UserSigner`.
///
/// Verify: `cargo test -p oic-service-api --test http_flow user_key`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrolledUser {
    /// The super wallet root id.
    pub root_id: RootId,
    /// The user party, `sw-user:<root>`.
    pub participant_id: ParticipantId,
    /// The network key the user key is built on.
    pub network_key_id: KeyId,
    /// The user key descriptor to enroll a wallet with (public key `X_u`).
    pub key: KeyDescriptor,
    /// The validators' common view at enrollment.
    pub view: UserKeyView,
    /// The registered approval passkey, once registered.
    pub passkey: Option<PasskeyRegistration>,
    /// The user point (`A_u`) in force when `passkey` was registered. The
    /// passkey can be replaced only after the share changes from it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkey_user_point: Option<Bytes>,
    /// The 32-byte Ed25519 identity key of each validator of the network
    /// key, to seal deals to (`UserDeal::seal`). Filled in replies of
    /// `GET /v1/users/{root}`; never stored.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub validator_identities: BTreeMap<ParticipantId, Bytes>,
}

/// What a device needs before `POST /v1/users` to deal a backup or escrow:
/// the network key's committee, threshold and validator identity keys, from
/// `GET /v1/user-networks/{network_key_id}` (read on every vault).
///
/// Verify: `cargo test -p oic-service-api --test http_flow user_key`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserNetwork {
    /// The FROST Ed25519 network key.
    pub network_key_id: KeyId,
    /// Its validators, the `committee` of `backup_deal` and `escrow_deal`.
    pub committee: Vec<ParticipantId>,
    /// Its threshold `t`.
    pub threshold: u16,
    /// Each validator's 32-byte Ed25519 identity key, for `seal`.
    pub validator_identities: BTreeMap<ParticipantId, Bytes>,
}

/// Body of `POST /v1/users/{root}/rotations` (deal kind `Rotation`) and
/// `POST /v1/users/{root}/network-delegation` (deal kind
/// `NetworkDelegation`): a deal from `UserShareKey::rotation_deal` or
/// `network_delegation_deal`, sealed with `UserDeal::seal` to the
/// `validator_identities` of `GET /v1/users/{root}`.
///
/// Verify: `cargo test -p oic-service-api --test http_flow user_key`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserDealRequest {
    /// The sealed deal.
    pub deal: SealedUserDeal,
}

/// Body of the lifecycle routes that take nothing:
/// `POST /v1/users/{root}/rotations/complete` and
/// `POST /v1/users/{root}/escrow/requests/complete`; send `{}`.
///
/// Verify: `cargo test -p oic-service-api --test http_flow user_key`
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserEmptyRequest {}

/// Body of `POST /v1/users/{root}/recoveries`: the backup factor's fresh
/// proof from `UserShareKey::sign_backup_request`.
///
/// Verify: `cargo test -p oic-service-api --test http_flow user_key`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupRecoveryRequest {
    /// The 64-byte proof.
    pub proof: Bytes,
}

/// Body of `POST /v1/users/{root}/recoveries/complete`: the mask from
/// `UserShareKey::backup_unseal_mask`, sent only after the backup delay.
///
/// Verify: `cargo test -p oic-service-api --test http_flow user_key`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupCompletionRequest {
    /// The 32-byte mask `m_b`.
    pub mask: Bytes,
}

/// Body of the lifecycle routes that take one signature:
/// `.../rotations/cancel` (`sign_rotation_cancel`),
/// `.../recoveries/cancel` (`sign_backup_cancel`),
/// `.../escrow/requests` (`sign_escrow_request`, by the escrow holder),
/// `.../escrow/requests/cancel` (`sign_escrow_cancel`) and
/// `.../escrow/withdraw` (`sign_escrow_withdrawal`).
///
/// Verify: `cargo test -p oic-service-api --test http_flow user_key`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserSignatureRequest {
    /// The 64-byte Ed25519 signature.
    pub signature: Bytes,
}

/// Body of `POST /v1/users/{root}/agent`: the capability and the current
/// share's signature from `UserShareKey::sign_agent_capability`.
///
/// Verify: `cargo test -p oic-service-api --test http_flow user_key`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentGrantRequest {
    /// Networks and session cap.
    pub capability: AgentCapability,
    /// The current share's signature over it.
    pub signature: Bytes,
}

/// Body of `POST /v1/users/{root}/agent/change`: a lowering or revocation
/// signed by the backup factor with `UserShareKey::sign_agent_change`.
///
/// Verify: `cargo test -p oic-service-api --test http_flow user_key`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentChangeRequest {
    /// `{"lower": {...}}` or `"revoke"`.
    pub change: AgentCapabilityChange,
    /// The backup factor's signature over it.
    pub signature: Bytes,
}

/// A protocol message relayed to or from the user's device. It carries only
/// what a user session exchanges in the open: round-1 commitments and the
/// signing package; nonces never leave the device. Convert with
/// `From<&PeerMessage>` and `Into<PeerMessage>`; the fields are those of
/// `oic_crypto_provider::PeerMessage`.
///
/// Verify: `cargo test -p oic-service-api --test http_flow user_key`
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

/// What the user's device is asked to do next in one session; answer each
/// with the matching [`UserReply`].
///
/// Verify: `cargo test -p oic-service-api --test http_flow user_key`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserStep {
    /// Re-verify the envelope, approve `statement` with the passkey, and
    /// answer [`UserReply::Opened`].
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
    /// Feed `messages` in order, release with the receipt, and answer
    /// [`UserReply::Released`].
    Release {
        /// The validators' round-1 messages and the signing package, in order.
        messages: Vec<UserRoundMessage>,
        /// The authority's release receipt.
        release_receipt: AuthorityReceipt,
        /// The coordinator's time.
        now: UnixSeconds,
    },
    /// Abort the session; answer [`UserReply::Aborted`].
    Abort,
}

/// The device's answer to a [`UserStep`], posted to
/// `POST /v1/users/{root}/sessions/{session}`.
///
/// Verify: `cargo test -p oic-service-api --test http_flow user_key`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserReply {
    /// Answer to `open`: the user's round-1 message and the passkey assertion
    /// (canonical carrier, `oic_webauthn::encode_assertion`).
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

/// One pending step, as `GET /v1/users/{root}/sessions` lists it.
///
/// Verify: `cargo test -p oic-service-api --test http_flow user_key`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingUserStep {
    /// The session to answer.
    pub session_id: SigningSessionId,
    /// What the device must do.
    pub step: UserStep,
}

struct Slot {
    root: RootId,
    vault: VaultId,
    step: UserStep,
    reply: Option<UserReply>,
    /// Set when the device answers `step`, and cleared only when a new step
    /// is installed: the coordinator takes `reply` while it works on, so the
    /// answered step must neither be listed again nor accept a second answer.
    answered: bool,
    buffered: Vec<PeerMessage>,
}

#[derive(Default)]
struct Inbox {
    slots: Mutex<BTreeMap<SigningSessionId, Slot>>,
    changed: Condvar,
}

/// The API's super wallet user desk: enrolled users, their passkeys, and
/// the relay between the coordinator and each user's device. See the module
/// docs.
///
/// Verify: `cargo test -p oic-service-api --test http_flow user_key`
pub struct UserDesk {
    store: Arc<ApiStore>,
    registry: Arc<dyn UserRegistry>,
    reply_timeout: Duration,
    inbox: Arc<Inbox>,
}

impl UserDesk {
    /// `store` is the API's store (users persist there); `reply_timeout`
    /// bounds how long a job waits for the device at each step.
    ///
    /// Verify: `cargo test -p oic-service-api --test http_flow user_key`
    pub fn new(store: Arc<ApiStore>, registry: Arc<dyn UserRegistry>, reply_timeout: Duration) -> Self {
        UserDesk { store, registry, reply_timeout, inbox: Arc::new(Inbox::default()) }
    }

    fn user(&self, root: &RootId) -> OicResult<Option<EnrolledUser>> {
        self.store.record(USER_KIND, &root.to_hex())
    }

    /// Run `call` on every validator and return their common view. Refuses
    /// validators that disagree or answer for another user or key
    /// (`Internal`).
    fn common(&self, network_key_id: &KeyId, call: &UserCall) -> OicResult<UserKeyView> {
        let views = self.registry.call(network_key_id, call)?;
        let view = views.first().cloned().ok_or_else(|| OicError::internal("no validator answered the user call"))?;
        if views.iter().any(|v| *v != view) || view.root_id != call.root_id() || view.network_key_id != *network_key_id {
            return Err(OicError::internal("validators returned different or foreign user views"));
        }
        Ok(view)
    }

    fn identities(&self, network_key_id: &KeyId) -> OicResult<BTreeMap<ParticipantId, Bytes>> {
        Ok(self.registry.validator_identities(network_key_id)?.into_iter().map(|(p, k)| (p, Bytes(k.to_vec()))).collect())
    }

    fn pending(&self, root: &RootId) -> Vec<(VaultId, PendingUserStep)> {
        self.inbox
            .slots
            .lock()
            .iter()
            .filter(|(_, s)| s.root == *root && !s.answered)
            .map(|(id, s)| (s.vault.clone(), PendingUserStep { session_id: id.clone(), step: s.step.clone() }))
            .collect()
    }

    fn answer(&self, root: &RootId, session: &SigningSessionId, vault_check: impl FnOnce(&VaultId) -> OicResult<()>, reply: UserReply) -> OicResult<()> {
        let mut slots = self.inbox.slots.lock();
        let slot = slots.get_mut(session).filter(|s| s.root == *root).ok_or_else(|| missing("user session step"))?;
        vault_check(&slot.vault)?;
        let fits = matches!(
            (&slot.step, &reply),
            (UserStep::Open { .. }, UserReply::Opened { .. } | UserReply::Refused { .. })
                | (UserStep::Release { .. }, UserReply::Released { .. } | UserReply::Refused { .. })
                | (UserStep::Abort, UserReply::Aborted)
        );
        if slot.answered || !fits {
            return Err(OicError::new(ErrorCode::Conflict, "the reply does not answer the session's pending step"));
        }
        if matches!(reply, UserReply::Aborted) {
            slots.remove(session);
        } else {
            slot.reply = Some(reply);
            slot.answered = true;
        }
        self.inbox.changed.notify_all();
        Ok(())
    }
}

impl UserEndpoints for UserDesk {
    fn user_endpoint(&self, participant: &ParticipantId) -> Option<Arc<dyn SignerEndpoint>> {
        let hex = participant.as_str().strip_prefix(oic_crypto_provider::USER_PARTICIPANT_PREFIX)?;
        let root = RootId(Hash32::from_hex(hex)?);
        if !is_user_participant(participant) || user_participant_id(&root) != *participant {
            return None;
        }
        let user = self.user(&root).ok()??;
        Some(Arc::new(RelayedUser { user, inbox: self.inbox.clone(), timeout: self.reply_timeout }))
    }
}

/// The user party of one enrolled user as a coordinator endpoint, relayed to
/// the user's device through the desk's inbox.
struct RelayedUser {
    user: EnrolledUser,
    inbox: Arc<Inbox>,
    timeout: Duration,
}

impl RelayedUser {
    /// Post `step` for `session` (replacing its pending step) and wait for
    /// the device's reply. The slot must exist; [`Self::open`] creates it
    /// with its first step under the same lock, so a device never sees a
    /// session without its real step.
    fn exchange(&self, session: &SigningSessionId, step: Option<UserStep>) -> OicResult<UserReply> {
        let mut slots = self.inbox.slots.lock();
        if let Some(step) = step {
            let slot = slots.get_mut(session).ok_or_else(|| missing("user session"))?;
            slot.step = step;
            slot.reply = None;
            slot.answered = false;
        }
        self.inbox.changed.notify_all();
        let deadline = Instant::now() + self.timeout;
        loop {
            let Some(slot) = slots.get_mut(session) else {
                return Err(OicError::new(ErrorCode::SessionRejected, "the user session ended while waiting for the device"));
            };
            if let Some(reply) = slot.reply.take() {
                return Ok(reply);
            }
            if self.inbox.changed.wait_until(&mut slots, deadline).timed_out() {
                slots.remove(session);
                return Err(OicError::new(ErrorCode::ApprovalRequired, "the user's device did not answer the session step in time"));
            }
        }
    }

    fn open(&self, envelope: &AuthorizationEnvelope, materials: &SigningMaterials, now: UnixSeconds) -> OicResult<ProtocolStep> {
        let body = &envelope.body;
        let user = UserKeyId::parse(&materials.key.key_id)?;
        if user.root_id != self.user.root_id || user_key_network(&materials.key).as_ref() != Some(&self.user.network_key_id) || body.key_id != materials.key.key_id {
            return Err(OicError::scope("the envelope is not for this user's key"));
        }
        let approver = self
            .user
            .passkey
            .as_ref()
            .ok_or_else(|| OicError::new(ErrorCode::ApprovalRequired, "register the user's passkey (POST /v1/users/{root}/passkeys) before signing"))?
            .approver()?;
        let payload = match body.native_signing_payloads.iter().filter(|p| p.required_key_id == body.key_id).collect::<Vec<_>>().as_slice() {
            [one] => (*one).clone(),
            _ => return Err(OicError::unsupported("the user co-signs exactly one payload per session")),
        };
        let party = UserParty::new(user, NativeNonceSlot::from_resources(&body.resource_reservations)?, body.operation_family_id.clone());
        let validators: Vec<ParticipantId> = body.participant_set.iter().filter(|p| **p != self.user.participant_id).cloned().collect();
        let statement = user_session_approval_hash(&body.signer_session_id, &self.user.network_key_id, &party, payload.message_or_digest.as_slice(), &validators);
        let session = &body.signer_session_id;
        {
            let mut slots = self.inbox.slots.lock();
            if slots.contains_key(session) {
                return Err(OicError::new(ErrorCode::Conflict, format!("session {session} was already opened")));
            }
            let step = UserStep::Open { envelope: envelope.clone(), materials: materials.clone(), now, statement };
            slots.insert(session.clone(), Slot { root: self.user.root_id, vault: body.vault_id.clone(), step, reply: None, answered: false, buffered: Vec::new() });
        }
        let reply = self.exchange(session, None);
        let checked = (|| match reply? {
            UserReply::Opened { round1, assertion } => {
                let assertion = assertion.ok_or_else(|| OicError::invalid_signature("a passkey approval of this session is required"))?;
                approver.verify_encoded(&statement, assertion.as_slice())?;
                if round1.from != self.user.participant_id || round1.session_id != *session || round1.round != 1 {
                    return Err(OicError::scope("the device's round-1 message is not the user's for this session"));
                }
                Ok(ProtocolStep::Send(vec![round1.into()]))
            }
            UserReply::Refused { error } => Err(error),
            _ => Err(OicError::internal("unexpected device reply")),
        })();
        if checked.is_err() {
            self.inbox.slots.lock().remove(session);
        }
        checked
    }
}

impl SignerEndpoint for RelayedUser {
    fn participant_id(&self) -> ParticipantId {
        self.user.participant_id.clone()
    }

    fn generation(&self) -> Epoch {
        Epoch(0)
    }

    fn open_session(&self, envelope: &AuthorizationEnvelope, materials: &SigningMaterials, now: UnixSeconds) -> OicResult<ProtocolStep> {
        self.open(envelope, materials, now)
    }

    fn receive(&self, session_id: &SigningSessionId, message: &PeerMessage) -> OicResult<ProtocolStep> {
        let mut slots = self.inbox.slots.lock();
        let slot = slots.get_mut(session_id).ok_or_else(|| missing("user session"))?;
        if slot.buffered.len() >= MAX_BUFFERED {
            return Err(OicError::invalid_request("too many messages for one user session"));
        }
        slot.buffered.push(message.clone());
        Ok(ProtocolStep::Waiting)
    }

    fn release(&self, session_id: &SigningSessionId, release_receipt: &AuthorityReceipt, now: UnixSeconds) -> OicResult<Vec<ProtocolStep>> {
        let messages = {
            let mut slots = self.inbox.slots.lock();
            let slot = slots.get_mut(session_id).ok_or_else(|| missing("user session"))?;
            std::mem::take(&mut slot.buffered).iter().map(UserRoundMessage::from).collect()
        };
        let reply = self.exchange(session_id, Some(UserStep::Release { messages, release_receipt: release_receipt.clone(), now }));
        self.inbox.slots.lock().remove(session_id);
        match reply? {
            UserReply::Released { share } => Ok(vec![ProtocolStep::Share(share)]),
            UserReply::Refused { error } => Err(error),
            _ => Err(OicError::internal("unexpected device reply")),
        }
    }

    fn aggregate(&self, _session_id: &SigningSessionId, _shares: &[(ParticipantId, Bytes)]) -> OicResult<SignatureBytes> {
        Err(OicError::unsupported("a validator aggregates user sessions: list the validators before the user party"))
    }

    fn abort(&self, session_id: &SigningSessionId) -> OicResult<()> {
        if let Some(slot) = self.inbox.slots.lock().get_mut(session_id) {
            slot.step = UserStep::Abort;
            slot.reply = None;
            slot.answered = false;
            slot.buffered.clear();
        }
        self.inbox.changed.notify_all();
        Ok(())
    }
}

impl<S: AuthorityStore> Api<S> {
    fn desk(&self) -> OicResult<&UserDesk> {
        self.users.as_deref().ok_or_else(|| OicError::unsupported("this API has no user desk configured"))
    }

    /// `user` with its key at the network key's newest enrolled epoch. The
    /// stored record keeps the epoch it was registered at; a refresh moves
    /// the validators' records of every user with the network key, so the
    /// descriptor the API hands out (to enroll the user's wallet) follows
    /// the network key's enrollment, wallet or not.
    fn at_current_epoch(&self, user: EnrolledUser) -> OicResult<EnrolledUser> {
        let network = self.key(&user.network_key_id)?;
        if network.key_epoch <= user.key.key_epoch {
            return Ok(user);
        }
        Ok(EnrolledUser { key: crate::assets::moved_user_key(&user.key, &network)?, ..user })
    }

    /// `POST /v1/users`: enroll a user share. See the module docs.
    /// Refuses: a proof that does not verify (`InvalidSignature`), a
    /// network key the catalog lacks (`NotFound`), a root id enrolled with
    /// another point (`Conflict`), validators that disagree (`Internal`).
    /// Repeating the same registration returns the stored record.
    ///
    /// Verify: `cargo test -p oic-service-api --test http_flow user_key`
    pub fn enroll_user(&self, principal: &ApiCredential, request: UserEnrollmentRequest) -> OicResult<EnrolledUser> {
        self.authorize_institution(principal, Scope::ManageUsers)?;
        let desk = self.desk()?;
        let UserEnrollmentRequest { network_key_id, registration, backup, escrow } = request;
        registration.verify()?;
        if backup.as_ref().is_some_and(|b| b.public.root_id != registration.root_id) || escrow.as_ref().is_some_and(|e| e.public.root_id != registration.root_id) {
            return Err(OicError::invalid_request("the backup and escrow deals must be for the registration's root id"));
        }
        let network = self.catalog.keys.get(&network_key_id).cloned().ok_or_else(|| missing("network key"))?;
        let root = registration.root_id;
        if let Some(existing) = desk.user(&root)? {
            return if existing.network_key_id == network_key_id && existing.view.user_point == registration.user_point {
                self.at_current_epoch(existing)
            } else {
                Err(OicError::new(ErrorCode::Conflict, "this root id is enrolled with another point or network key"))
            };
        }
        let view = if backup.is_none() && escrow.is_none() {
            let views = desk.registry.register(&network_key_id, &registration)?;
            let view = views.first().cloned().ok_or_else(|| OicError::internal("no validator registered the user"))?;
            if views.iter().any(|v| *v != view) || view.root_id != root || view.network_key_id != network_key_id {
                return Err(OicError::internal("validators returned different or foreign user views"));
            }
            view
        } else {
            desk.common(&network_key_id, &UserCall::Register { registration: registration.clone(), escrow, backup })?
        };
        if view.user_point != registration.user_point {
            return Err(OicError::internal("validators registered another user point"));
        }
        // The network key at its newest enrolled epoch, read after the
        // validators registered the user at `view.key_epoch`, so an
        // enrollment that activated meanwhile is seen. When the validators
        // are ahead of it (a refresh whose enrollment is not active yet), the
        // user is stored at the enrolled epoch, and every read of the user
        // returns its key at the network's newest enrolled epoch
        // (`at_current_epoch`). The validators never lag the enrollment.
        let network = &self.newest_epoch(network)?;
        if network.key_epoch > view.key_epoch {
            return Err(OicError::internal(format!("validators registered the user at epoch {}, below the enrolled epoch {}", view.key_epoch.0, network.key_epoch.0)));
        }
        let user = EnrolledUser {
            root_id: root,
            participant_id: user_participant_id(&root),
            network_key_id: network_key_id.clone(),
            key: user_key_descriptor(network, &UserKeyId::new(root, SchemeId::Ed25519Pure), view.address_public_key())?,
            view,
            passkey: None,
            passkey_user_point: None,
            validator_identities: BTreeMap::new(),
        };
        let stored = self.store.insert_record(USER_KIND, &root.to_hex(), &user)?;
        if stored != user {
            return Err(OicError::new(ErrorCode::Conflict, "this root id was enrolled concurrently"));
        }
        self.at_current_epoch(stored)
    }

    /// `POST /v1/users/{root}/passkeys`: register the passkey that approves
    /// each user-side session; the same one again returns the record.
    ///
    /// How to replace it after a rotation or recovery (for example when the
    /// recovered factor replaced a lost passkey): create the new passkey,
    /// sign its SEC1 key with the current share
    /// (`UserShareKey::sign_approval_passkey` over the current view) and send
    /// it as `signature`. The replacement is allowed only once the user point
    /// differs from the one in force when the current passkey was registered,
    /// so a thief holding an unchanged share cannot swap the passkey; the
    /// rotation or recovery delay guards that change.
    ///
    /// Refuses an invalid key or configuration (`InvalidRequest`, from
    /// `oic_webauthn::validate_credential`), an unknown user (`NotFound`), a
    /// different passkey without `signature` (`Conflict`), a replacement
    /// before the share changed (`PolicyDenied`), and a signature by any
    /// other share or over another passkey or view (`InvalidSignature`).
    ///
    /// Verify: `cargo test -p oic-service-api --test http_flow user_key`
    pub fn register_passkey(&self, principal: &ApiCredential, root: &str, passkey: PasskeyRegistration) -> OicResult<EnrolledUser> {
        self.authorize_institution(principal, Scope::ManageUsers)?;
        let desk = self.desk()?;
        let root = parse_root(root)?;
        let old = desk.user(&root)?.ok_or_else(|| missing("user"))?;
        let signature = passkey.signature.clone();
        let passkey = PasskeyRegistration { signature: None, ..passkey };
        passkey.approver()?;
        if old.passkey.as_ref() == Some(&passkey) {
            return self.at_current_epoch(old);
        }
        let view = desk.common(&old.network_key_id, &UserCall::View { root_id: root })?;
        if old.passkey.is_some() {
            let signature = signature.ok_or_else(|| {
                OicError::new(ErrorCode::Conflict, "a passkey is already registered for this user; replace it with the current share's signature after a rotation or recovery")
            })?;
            if old.passkey_user_point.as_ref().is_none_or(|p| *p == view.user_point) {
                return Err(OicError::policy_denied("the share has not changed since this passkey was registered; rotate or recover first"));
            }
            verify_approval_passkey(&view, passkey.public_key_sec1.as_slice(), signature.as_slice())?;
        }
        let new = EnrolledUser { passkey: Some(passkey), passkey_user_point: Some(view.user_point), ..old.clone() };
        self.store.replace_record(USER_KIND, &root.to_hex(), &old, &new)?;
        self.at_current_epoch(new)
    }

    /// `GET /v1/users/{root}` (read on every vault): the enrolled user with
    /// the validators' live common view (pending recoveries and rotations,
    /// agent, escrow) and `validator_identities`, the keys a device seals
    /// deals to. Refuses an unknown user (`NotFound`) and validators that
    /// disagree (`Internal`).
    ///
    /// Verify: `cargo test -p oic-service-api --test http_flow user_key`
    pub fn enrolled_user(&self, principal: &ApiCredential, root: &str) -> OicResult<EnrolledUser> {
        self.authorize_institution(principal, Scope::Read)?;
        let desk = self.desk()?;
        let root = parse_root(root)?;
        let user = desk.user(&root)?.ok_or_else(|| missing("user"))?;
        let view = desk.common(&user.network_key_id, &UserCall::View { root_id: root })?;
        let validator_identities = desk.identities(&user.network_key_id)?;
        self.at_current_epoch(EnrolledUser { view, validator_identities, ..user })
    }

    /// `GET /v1/user-networks/{network_key_id}` (read, manage_users or
    /// manage_users or administer on every vault): the
    /// committee, threshold and validator identity keys a device needs to
    /// deal and seal a backup or escrow before `POST /v1/users`. Refuses a
    /// key the catalog lacks (`NotFound`).
    ///
    /// Verify: `cargo test -p oic-service-api --test http_flow user_key`
    pub fn user_network(&self, principal: &ApiCredential, network_key_id: &str) -> OicResult<UserNetwork> {
        self.authorize_institution(principal, Scope::Read).or_else(|_| self.authorize_institution(principal, Scope::ManageUsers))?;
        let desk = self.desk()?;
        let key = self.newest_epoch(self.catalog.keys.get(&KeyId::unchecked(network_key_id)).cloned().ok_or_else(|| missing("network key"))?)?;
        Ok(UserNetwork {
            network_key_id: key.key_id.clone(),
            committee: key.participants.clone(),
            threshold: key.threshold,
            validator_identities: desk.identities(&key.key_id)?,
        })
    }

    /// Forward one lifecycle step to every validator and return their common
    /// view; `build` gets the root id and the API clock (Unix seconds).
    /// Needs `manage_users` (or `administer`) on every vault. Stores the new view in the user's
    /// record (a later write wins; `GET /v1/users/{root}` reads the
    /// validators live).
    fn user_write(&self, principal: &ApiCredential, root: &str, build: impl FnOnce(RootId, u64) -> OicResult<UserCall>) -> OicResult<UserKeyView> {
        self.authorize_institution(principal, Scope::ManageUsers)?;
        let desk = self.desk()?;
        let root = parse_root(root)?;
        let user = desk.user(&root)?.ok_or_else(|| missing("user"))?;
        let call = build(root, self.clock.now().0)?;
        if call.root_id() != root {
            return Err(OicError::invalid_request("the body is for another root id than the path"));
        }
        // Cancellations and completions report the delay they end, so read it first.
        let ends_a_delay = matches!(
            call,
            UserCall::CompleteRotation { .. }
                | UserCall::CancelRotation { .. }
                | UserCall::CancelBackupRecovery { .. }
                | UserCall::CompleteBackupRecovery { .. }
                | UserCall::CancelEscrowRecovery { .. }
                | UserCall::CompleteEscrowRecovery { .. }
        );
        let before = if ends_a_delay { Some(desk.common(&user.network_key_id, &UserCall::View { root_id: root })?) } else { None };
        let view = desk.common(&user.network_key_id, &call)?;
        for event in delay_events(&call, before.as_ref(), &view) {
            self.reconciler.record_user_delay(event, self.clock.now())?;
        }
        let mut old = user;
        for _ in 0..3 {
            if old.view == view {
                break;
            }
            let new = EnrolledUser { view: view.clone(), ..old.clone() };
            match self.store.replace_record(USER_KIND, &root.to_hex(), &old, &new) {
                Ok(()) => break,
                Err(e) if e.code == ErrorCode::Conflict => old = desk.user(&root)?.ok_or_else(|| missing("user"))?,
                Err(e) => return Err(e),
            }
        }
        Ok(view)
    }

    /// `POST /v1/users/{root}/rotations` (manage_users or administer on every vault): a
    /// rotation deal sealed to the validators. It applies at once, or waits
    /// for the primary delay of an enrolled backup's exit authority (then
    /// `pending_rotation` shows it; complete it with
    /// [`Self::complete_user_rotation`]). Refuses another deal kind or root
    /// (`InvalidRequest`), then whatever `accept_sealed_user_deal_at`
    /// refuses.
    ///
    /// Verify: `cargo test -p oic-service-api --test http_flow user_key`
    pub fn rotate_user(&self, principal: &ApiCredential, root: &str, request: UserDealRequest) -> OicResult<UserKeyView> {
        if !matches!(request.deal.public.kind, UserDealKind::Rotation { .. }) {
            return Err(OicError::invalid_request("this route takes a rotation deal; send network delegation to /network-delegation"));
        }
        self.user_write(principal, root, |_, now| Ok(UserCall::AcceptDeal { deal: request.deal, now }))
    }

    /// `POST /v1/users/{root}/rotations/complete` (manage_users or administer on
    /// every vault): apply the pending rotation once its primary delay passed
    /// (`PolicyDenied` before; `NotFound` with none pending).
    ///
    /// Verify: `cargo test -p oic-service-api --test http_flow user_key`
    pub fn complete_user_rotation(&self, principal: &ApiCredential, root: &str, _request: UserEmptyRequest) -> OicResult<UserKeyView> {
        self.user_write(principal, root, |root_id, now| Ok(UserCall::CompleteRotation { root_id, now }))
    }

    /// `POST /v1/users/{root}/rotations/cancel` (manage_users or administer on every vault):
    /// the current share cancels the held rotation
    /// (`UserShareKey::sign_rotation_cancel`); `NotFound` with none held,
    /// `InvalidSignature` for any other signer or another held rotation.
    ///
    /// Verify: `cargo test -p oic-service-api --test http_flow user_key`
    pub fn cancel_user_rotation(&self, principal: &ApiCredential, root: &str, request: UserSignatureRequest) -> OicResult<UserKeyView> {
        self.user_write(principal, root, |root_id, _| Ok(UserCall::CancelRotation { root_id, signature: request.signature }))
    }

    /// `POST /v1/users/{root}/network-delegation` (manage_users or administer on
    /// every vault): refused (`UnsupportedCapability`, HTTP 400) for every
    /// deal, and nothing is sent to a validator. A delegated user signs with
    /// the validators alone, but this API, the coordinator's user driver and
    /// the signer still require the user party in every session, so a
    /// delegated user could never spend through the API again, and
    /// delegation also ends rotation and recovery. The provider-level
    /// delegation (`accept_sealed_user_deal_at` with a `NetworkDelegation`
    /// deal) stays tested; open this route once the validator-only session
    /// path is wired. A deal of another kind is refused first
    /// (`InvalidRequest`).
    ///
    /// Verify: `cargo test -p oic-service-api --test http_flow user_key`
    pub fn delegate_user_to_network(&self, principal: &ApiCredential, root: &str, request: UserDealRequest) -> OicResult<UserKeyView> {
        self.authorize_institution(principal, Scope::ManageUsers)?;
        if request.deal.public.kind != UserDealKind::NetworkDelegation {
            return Err(OicError::invalid_request("this route takes a network delegation deal; send rotations to /rotations"));
        }
        parse_root(root)?;
        Err(OicError::unsupported(
            "network delegation is refused until validator-only signing is wired through the API, coordinator and signer; a delegated user could not spend",
        ))
    }

    /// `POST /v1/users/{root}/recoveries` (manage_users or administer on every vault): the
    /// backup factor requests a recovery; the backup delay starts.
    ///
    /// Verify: `cargo test -p oic-service-api --test http_flow user_key`
    pub fn request_user_recovery(&self, principal: &ApiCredential, root: &str, request: BackupRecoveryRequest) -> OicResult<UserKeyView> {
        self.user_write(principal, root, |root_id, now| Ok(UserCall::RequestBackupRecovery { root_id, proof: request.proof, now }))
    }

    /// `POST /v1/users/{root}/recoveries/cancel` (manage_users or administer on
    /// every vault): the current share cancels a pending backup recovery
    /// (`InvalidSignature` for any other signer).
    ///
    /// Verify: `cargo test -p oic-service-api --test http_flow user_key`
    pub fn cancel_user_recovery(&self, principal: &ApiCredential, root: &str, request: UserSignatureRequest) -> OicResult<UserKeyView> {
        self.user_write(principal, root, |root_id, _| Ok(UserCall::CancelBackupRecovery { root_id, signature: request.signature }))
    }

    /// `POST /v1/users/{root}/recoveries/complete` (manage_users or administer on
    /// every vault): after the backup delay, the mask unseals the backup deal and
    /// the backup factor becomes the user share (same address).
    ///
    /// Verify: `cargo test -p oic-service-api --test http_flow user_key`
    pub fn complete_user_recovery(&self, principal: &ApiCredential, root: &str, request: BackupCompletionRequest) -> OicResult<UserKeyView> {
        self.user_write(principal, root, |root_id, now| Ok(UserCall::CompleteBackupRecovery { root_id, mask: request.mask, now }))
    }

    /// `POST /v1/users/{root}/escrow/requests` (manage_users or administer on every vault):
    /// the escrow holder's request; the escrow delay starts.
    ///
    /// Verify: `cargo test -p oic-service-api --test http_flow user_key`
    pub fn request_user_escrow(&self, principal: &ApiCredential, root: &str, request: UserSignatureRequest) -> OicResult<UserKeyView> {
        self.user_write(principal, root, |root_id, now| Ok(UserCall::RequestEscrowRecovery { root_id, signature: request.signature, now }))
    }

    /// `POST /v1/users/{root}/escrow/requests/cancel` (manage_users or administer on
    /// every vault): the current share cancels a pending escrow recovery.
    ///
    /// Verify: `cargo test -p oic-service-api --test http_flow user_key`
    pub fn cancel_user_escrow(&self, principal: &ApiCredential, root: &str, request: UserSignatureRequest) -> OicResult<UserKeyView> {
        self.user_write(principal, root, |root_id, _| Ok(UserCall::CancelEscrowRecovery { root_id, signature: request.signature }))
    }

    /// `POST /v1/users/{root}/escrow/requests/complete` (manage_users or administer on
    /// every vault): complete a pending escrow recovery after its delay.
    ///
    /// Verify: `cargo test -p oic-service-api --test http_flow user_key`
    pub fn complete_user_escrow(&self, principal: &ApiCredential, root: &str, _request: UserEmptyRequest) -> OicResult<UserKeyView> {
        self.user_write(principal, root, |root_id, now| Ok(UserCall::CompleteEscrowRecovery { root_id, now }))
    }

    /// `POST /v1/users/{root}/escrow/withdraw` (manage_users or administer on every vault):
    /// the current share withdraws the escrow consent for good.
    ///
    /// Verify: `cargo test -p oic-service-api --test http_flow user_key`
    pub fn withdraw_user_escrow(&self, principal: &ApiCredential, root: &str, request: UserSignatureRequest) -> OicResult<UserKeyView> {
        self.user_write(principal, root, |root_id, _| Ok(UserCall::WithdrawEscrow { root_id, signature: request.signature }))
    }

    /// `POST /v1/users/{root}/agent` (manage_users or administer on every vault): put the
    /// user under an agent capability signed by the current share.
    ///
    /// Verify: `cargo test -p oic-service-api --test http_flow user_key`
    pub fn grant_user_agent(&self, principal: &ApiCredential, root: &str, request: AgentGrantRequest) -> OicResult<UserKeyView> {
        self.user_write(principal, root, |root_id, _| Ok(UserCall::GrantAgent { root_id, capability: request.capability, signature: request.signature }))
    }

    /// `POST /v1/users/{root}/agent/change` (manage_users or administer on every vault):
    /// lower or revoke the agent capability with the backup factor.
    ///
    /// Verify: `cargo test -p oic-service-api --test http_flow user_key`
    pub fn change_user_agent(&self, principal: &ApiCredential, root: &str, request: AgentChangeRequest) -> OicResult<UserKeyView> {
        self.user_write(principal, root, |root_id, _| Ok(UserCall::ChangeAgent { root_id, change: request.change, signature: request.signature }))
    }

    /// `GET /v1/users/{root}/sessions`: the steps waiting for the user's
    /// device, limited to the vaults where `principal` holds `submit`.
    ///
    /// Verify: `cargo test -p oic-service-api --test http_flow user_key`
    pub fn user_sessions(&self, principal: &ApiCredential, root: &str) -> OicResult<Vec<PendingUserStep>> {
        let root = parse_root(root)?;
        Ok(self.desk()?.pending(&root).into_iter().filter(|(vault, _)| self.authorize(principal, vault, Scope::Submit).is_ok()).map(|(_, s)| s).collect())
    }

    /// `POST /v1/users/{root}/sessions/{session_id}`: the device's answer to
    /// the session's pending step (`submit` on the wallet's vault). Refuses
    /// an answer that does not fit the pending step (`Conflict`) and an
    /// unknown session (`NotFound`).
    ///
    /// Verify: `cargo test -p oic-service-api --test http_flow user_key`
    pub fn answer_user_session(&self, principal: &ApiCredential, root: &str, session: &str, reply: UserReply) -> OicResult<()> {
        let root = parse_root(root)?;
        self.desk()?.answer(&root, &SigningSessionId::unchecked(session), |vault| self.authorize(principal, vault, Scope::Submit), reply)
    }
}

/// The `user.*` delay events one lifecycle call produced, from the common
/// view before (read only for cancellations and completions) and after it:
/// a held rotation, a backup or escrow recovery requested, cancelled or
/// completed, each with its attempt and `ready_at`.
fn delay_events(call: &UserCall, before: Option<&UserKeyView>, after: &UserKeyView) -> Vec<LifecycleEventKind> {
    let root_id = after.root_id.0;
    let rotation = |v: &UserKeyView| v.pending_rotation.as_ref().map(|p| UserDelayEvent { root_id, attempt: None, ready_at: UnixSeconds(p.ready_at) });
    let backup = |v: &UserKeyView| {
        v.backup.as_ref().and_then(|b| b.pending).map(|p| UserDelayEvent { root_id, attempt: Some(p.attempt), ready_at: UnixSeconds(p.ready_at) })
    };
    let escrow = |v: &UserKeyView| {
        v.escrow.as_ref().and_then(|e| e.pending).map(|p| UserDelayEvent { root_id, attempt: Some(p.attempt), ready_at: UnixSeconds(p.ready_at) })
    };
    let event = match call {
        UserCall::AcceptDeal { .. } => rotation(after).map(LifecycleEventKind::UserRotationPending),
        UserCall::CompleteRotation { .. } => before.and_then(rotation).map(LifecycleEventKind::UserRotationCompleted),
        UserCall::CancelRotation { .. } => before.and_then(rotation).map(LifecycleEventKind::UserRotationCancelled),
        UserCall::RequestBackupRecovery { .. } => backup(after).map(LifecycleEventKind::UserBackupRecoveryRequested),
        UserCall::CancelBackupRecovery { .. } => before.and_then(backup).map(LifecycleEventKind::UserBackupRecoveryCancelled),
        UserCall::CompleteBackupRecovery { .. } => before.and_then(backup).map(LifecycleEventKind::UserBackupRecoveryCompleted),
        UserCall::RequestEscrowRecovery { .. } => escrow(after).map(LifecycleEventKind::UserEscrowRecoveryRequested),
        UserCall::CancelEscrowRecovery { .. } => before.and_then(escrow).map(LifecycleEventKind::UserEscrowRecoveryCancelled),
        UserCall::CompleteEscrowRecovery { .. } => before.and_then(escrow).map(LifecycleEventKind::UserEscrowRecoveryCompleted),
        _ => None,
    };
    event.into_iter().collect()
}

fn parse_root(hex: &str) -> OicResult<RootId> {
    if hex.len() != 64 || hex.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(OicError::invalid_request("root id must be 64 lowercase hex characters"));
    }
    Hash32::from_hex(hex).map(RootId).ok_or_else(|| OicError::invalid_request("root id must be 64 lowercase hex characters"))
}
