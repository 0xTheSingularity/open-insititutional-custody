//! Super wallet users over the HTTP API (FROST Ed25519). Not audited; never
//! use with real funds.
//!
//! How to use it:
//!
//! 1. Build a [`UserDesk`] over the API store and a [`UserRegistry`] that
//!    forwards a registration to every validator of the network key. Give
//!    the same `Arc` to the coordinator
//!    (`SigningCoordinator::with_user_endpoints`) and to [`Api::users`].
//! 2. `POST /v1/users` ([`Api::enroll_user`], administer on every vault)
//!    with `{ network_key_id, registration }`: the user's `A_u` and its
//!    Schnorr proof of knowledge bound to `root_id`
//!    (`UserShareKey::register`). The proof is checked before any validator
//!    is called; every validator must return the same view. The reply holds
//!    the user key descriptor `sw-user-key/ed25519_pure/<root>`: enroll a
//!    wallet at its `X_u` with `POST /v1/vaults/{id}/wallets`, and put
//!    `sw-user:<root>` in the key's participant set after at least `t`
//!    validators.
//! 3. `POST /v1/users/{root}/passkeys` ([`Api::register_passkey`],
//!    administer on every vault) with the user's P-256 passkey (SEC1 key, RP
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
//! Verify: `cargo test -p oic-service-api --test http_flow user_key`
use crate::{missing, Api, ApiStore, ApiCredential, Scope};
use oic_authorization_state::AuthorityStore;
use oic_crypto_provider::{
    is_user_participant, user_key_descriptor, user_key_network, user_participant_id, user_session_approval_hash, NativeNonceSlot, PeerMessage,
    ProtocolStep, RootId, UserKeyId, UserParty,
};
use oic_crypto_provider_frost_ed25519::user_share::{PasskeyApprover, UserKeyView, UserRegistration};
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
}

/// Body of `POST /v1/users`: send it with an administer bearer after the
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
}

/// Body of `POST /v1/users/{root}/passkeys`: the passkey that approves each
/// user-side session. Send the public key from the passkey's registration.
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

    /// `POST /v1/users`: enroll a user share. See the module docs.
    /// Refuses: a proof that does not verify (`InvalidSignature`), a
    /// network key the catalog lacks (`NotFound`), a root id enrolled with
    /// another point (`Conflict`), validators that disagree (`Internal`).
    /// Repeating the same registration returns the stored record.
    ///
    /// Verify: `cargo test -p oic-service-api --test http_flow user_key`
    pub fn enroll_user(&self, principal: &ApiCredential, request: UserEnrollmentRequest) -> OicResult<EnrolledUser> {
        self.authorize_institution(principal, Scope::Administer)?;
        let desk = self.desk()?;
        let UserEnrollmentRequest { network_key_id, registration } = request;
        registration.verify()?;
        let network = self.catalog.keys.get(&network_key_id).ok_or_else(|| missing("network key"))?;
        let root = registration.root_id;
        if let Some(existing) = desk.user(&root)? {
            return if existing.network_key_id == network_key_id && existing.view.user_point == registration.user_point {
                Ok(existing)
            } else {
                Err(OicError::new(ErrorCode::Conflict, "this root id is enrolled with another point or network key"))
            };
        }
        let views = desk.registry.register(&network_key_id, &registration)?;
        let view = views.first().cloned().ok_or_else(|| OicError::internal("no validator registered the user"))?;
        if views.iter().any(|v| *v != view) || view.root_id != root || view.user_point != registration.user_point || view.network_key_id != network_key_id {
            return Err(OicError::internal("validators returned different or foreign user views"));
        }
        let user = EnrolledUser {
            root_id: root,
            participant_id: user_participant_id(&root),
            network_key_id: network_key_id.clone(),
            key: user_key_descriptor(network, &UserKeyId::new(root, SchemeId::Ed25519Pure), view.address_public_key())?,
            view,
            passkey: None,
        };
        let stored = self.store.insert_record(USER_KIND, &root.to_hex(), &user)?;
        if stored != user {
            return Err(OicError::new(ErrorCode::Conflict, "this root id was enrolled concurrently"));
        }
        Ok(stored)
    }

    /// `POST /v1/users/{root}/passkeys`: register the passkey that approves
    /// each user-side session. Refuses an invalid key or configuration
    /// (`InvalidRequest`, from `oic_webauthn::validate_credential`), an
    /// unknown user (`NotFound`), and a different passkey once one is
    /// registered (`Conflict`); the same one again returns the record.
    ///
    /// Verify: `cargo test -p oic-service-api --test http_flow user_key`
    pub fn register_passkey(&self, principal: &ApiCredential, root: &str, passkey: PasskeyRegistration) -> OicResult<EnrolledUser> {
        self.authorize_institution(principal, Scope::Administer)?;
        let desk = self.desk()?;
        let root = parse_root(root)?;
        let old = desk.user(&root)?.ok_or_else(|| missing("user"))?;
        passkey.approver()?;
        match &old.passkey {
            Some(p) if *p == passkey => return Ok(old),
            Some(_) => return Err(OicError::new(ErrorCode::Conflict, "a passkey is already registered for this user")),
            None => {}
        }
        let new = EnrolledUser { passkey: Some(passkey), ..old.clone() };
        self.store.replace_record(USER_KIND, &root.to_hex(), &old, &new)?;
        Ok(new)
    }

    /// `GET /v1/users/{root}` (read on every vault): the enrolled user.
    ///
    /// Verify: `cargo test -p oic-service-api --test http_flow user_key`
    pub fn enrolled_user(&self, principal: &ApiCredential, root: &str) -> OicResult<EnrolledUser> {
        self.authorize_institution(principal, Scope::Read)?;
        self.desk()?.user(&parse_root(root)?)?.ok_or_else(|| missing("user"))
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

fn parse_root(hex: &str) -> OicResult<RootId> {
    if hex.len() != 64 || hex.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(OicError::invalid_request("root id must be 64 lowercase hex characters"));
    }
    Hash32::from_hex(hex).map(RootId).ok_or_else(|| OicError::invalid_request("root id must be 64 lowercase hex characters"))
}
