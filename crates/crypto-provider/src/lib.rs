//! # oic-crypto-provider
//!
//! The narrow interface between the signer boundary and a selected threshold
//! signing backend (RFC 0001 §6.1):
//!
//! ```text
//! capabilities()
//! generate_distributed_key(ceremony)
//! start_signing_session(authorized_native_payloads, participant_set)
//! advance_protocol(session_id, authenticated_peer_message)
//! verify_result(public_key, native_payload, signature)
//! refresh_shares(ceremony)       # only if reviewed backend supports it
//! recover_or_replace(ceremony)   # explicit profile, never generic export
//! ```
//!
//! A backend declares exactly what it supports. The signer never calls an
//! operation the descriptor does not declare, and never treats a backend that
//! requires all participants as a t-of-n implementation.
//!
//! ## One-time state contract (§6.3)
//!
//! Every backend exposes its one-time secrets (nonces / preprocessing) through
//! [`OneTimeStateLedger`]. The signer consumes a record *before* it hands the
//! dependent protocol output to the coordinator. Backends never consume
//! implicitly.
//!
//! ## How to use it
//!
//! - To add a backend, implement [`CryptoProvider`] in a new
//!   `oic-crypto-provider-<scheme>` crate, declare everything in its
//!   [`BackendDescriptor`], and consume through [`OneTimeStateLedger`]
//!   before any share leaves. `crates/crypto-provider-dev` (single key,
//!   development only), `crates/crypto-provider-frost-ed25519` and
//!   `crates/crypto-provider-cggmp24-secp256k1` are the worked examples.
//! - To drive a backend, check the ceremony with [`check_topology`], then
//!   follow the call order in [`CryptoProvider`]'s docs; `oic_signer::Signer`
//!   is the caller that wraps it in envelope checks.
//! - For a user-held share of a super wallet key, see [`user_share`] and
//!   [`CryptoProvider::start_user_signing_session`].
//!
//! Class S values ([`PeerMessage`], [`ProtocolStep`],
//! [`DistributedKeyResult`]) have no `Serialize` and a redacting `Debug`;
//! the `compile_fail` doctests on each keep it that way.

pub mod derivation;
pub mod user_share;

use oic_domain_types::*;
use serde::{Deserialize, Serialize};
use std::fmt;
pub use derivation::*;
pub use user_share::*;

/// Threshold topology the backend has been reviewed to support.
///
/// Check a requested ceremony against it with [`check_topology`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ThresholdTopology {
    /// Real t-of-n threshold signing. `min_threshold <= t <= n <= max_participants`.
    Threshold { max_participants: u16, min_threshold: u16 },
    /// Every participant must contribute. MUST NOT be exposed as t-of-n.
    AllParticipants { participants: u16 },
    /// Single key, no secret sharing. Development and conformance only.
    SingleKeyDevelopmentOnly,
}

/// What a backend expects as the message to sign, so the signer can check a
/// [`NativeSigningPayload`] has the right shape before starting a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageConvention {
    /// Caller supplies a 32-byte digest; backend signs it directly.
    Prehashed32,
    /// Caller supplies the full message; backend applies the scheme's own hashing.
    PureMessage,
}

/// Declared capabilities. Absence is denial.
///
///
/// Read it with [`CryptoProvider::capabilities`] before any ceremony or
/// session, and show `security_note` to operators. The signer refuses any
/// operation the descriptor does not declare (for example
/// [`CryptoProvider::refresh_shares`] when `supports_refresh` is false).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendDescriptor {
    /// Stable backend identifier, such as `frost-ed25519`.
    pub backend_id: String,
    /// Pinned upstream commit / crate version.
    pub pinned_version: String,
    /// SPDX license of the upstream library.
    pub license: String,
    /// The one signature scheme this backend produces.
    pub scheme: SchemeId,
    /// Whether payloads are 32-byte digests or full messages.
    pub message_convention: MessageConvention,
    /// The participant/threshold shapes the backend supports.
    pub topology: ThresholdTopology,
    /// Whether [`CryptoProvider::refresh_shares`] is implemented.
    pub supports_refresh: bool,
    /// Whether [`CryptoProvider::recover_or_replace`] is implemented.
    pub supports_recover_or_replace: bool,
    /// Whether signatures verify under the chain's native verifier unchanged.
    pub native_verifier_compatible: bool,
    /// Whether one-time state (nonces/preprocessing) exists and must be ledgered.
    pub has_one_time_state: bool,
    /// First protocol round whose processing can reveal a signature share or
    /// a complete signature. The signer processes peer messages with
    /// `round < share_producing_round` freely (commitments, auxiliary data)
    /// and withholds messages at or after it until the authorization-state
    /// authority's *release* receipt is present (§5.4 step 5).
    pub share_producing_round: u16,
    /// Human-readable security note that MUST be shown in operator tooling.
    pub security_note: String,
}

/// Input to [`CryptoProvider::generate_distributed_key`]: which key to create,
/// for whom, and with which participants and threshold.
///
/// Validate it with [`check_topology`] first; a backend refuses shapes its
/// [`ThresholdTopology`] does not allow.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeygenCeremony {
    /// Id of the key to create.
    pub key_id: KeyId,
    /// Key epoch; bumped by refresh or replacement.
    pub key_epoch: Epoch,
    /// Institution that owns the key.
    pub institution_id: InstitutionId,
    /// Environment (such as `mainnet`, `testnet` or `dev`) the key belongs to; keys never cross environments.
    pub environment_id: EnvironmentId,
    /// Participants that receive a share, `n` of them.
    pub participants: Vec<ParticipantId>,
    /// Signers needed, `t`.
    pub threshold: u16,
    /// Networks the key may sign for.
    pub networks: Vec<NetworkId>,
    /// Name of the recovery profile that governs this key.
    pub recovery_profile: String,
}

/// Authenticated protocol message between participants (§6.4). Transport
/// authenticates sender/recipient; the backend additionally binds
/// session, round, and sequence.
/// General-purpose serialization is deliberately unavailable for Class S.
/// ```compile_fail
/// use oic_crypto_provider::PeerMessage;
/// fn encode<T: serde::Serialize>(_: &T) {}
/// fn broadcast(message: &PeerMessage) { encode(message); }
/// ```
///
///
/// How to use it: send each message in a [`ProtocolStep::Send`] over the
/// authenticated transport, and pass every received one to
/// [`CryptoProvider::advance_protocol`]. Backends refuse messages for another
/// session, key or epoch, from a stale generation, or out of round order.
#[derive(Clone, PartialEq, Eq)]
pub struct PeerMessage {
    /// Signing session the message belongs to.
    pub session_id: SigningSessionId,
    /// Key being used.
    pub key_id: KeyId,
    /// Epoch of that key.
    pub key_epoch: Epoch,
    /// Sender.
    pub from: ParticipantId,
    /// Sender's signer-instance generation (§6.3). Peers reject messages from
    /// a generation older than the roster's current generation for `from`.
    pub from_generation: Epoch,
    /// `None` = broadcast.
    pub to: Option<ParticipantId>,
    /// Protocol round; rounds at or after the descriptor's
    /// `share_producing_round` are withheld until release.
    pub round: u16,
    /// Sender's message sequence within the session.
    pub sequence: u64,
    /// Backend protocol version; peers refuse a mismatch.
    pub protocol_version: String,
    /// Opaque backend message bytes. Class S: never logged.
    pub payload: Bytes,
}

/// Result of advancing a protocol by one message. May contain Class S.
/// ```compile_fail
/// use oic_crypto_provider::ProtocolStep;
/// fn encode<T: serde::Serialize>(_: &T) {}
/// fn record(step: &ProtocolStep) { encode(step); }
/// ```
#[derive(Clone, PartialEq, Eq)]
pub enum ProtocolStep {
    /// Messages this participant must send next.
    Send(Vec<PeerMessage>),
    /// Waiting for more peer input.
    Waiting,
    /// Protocol produced a signature share / partial that the coordinator aggregates.
    Share(Bytes),
    /// Protocol produced a complete signature (aggregating participants only).
    Complete(SignatureBytes),
    /// Protocol aborted; one-time state consumed and never reusable.
    Aborted(String),
}

impl fmt::Debug for PeerMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PeerMessage([REDACTED])")
    }
}

impl fmt::Debug for ProtocolStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProtocolStep([REDACTED])")
    }
}

/// Record of a one-time secret's identity and durable consumption state (§6.3).
///
///
/// Returned by [`OneTimeStateLedger::allocate`]; once `consumed` it can never
/// back another share.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OneTimeStateRecord {
    /// Ledger-unique record id.
    pub record_id: String,
    /// Key the one-time state belongs to.
    pub key_id: KeyId,
    /// Epoch of that key.
    pub key_epoch: Epoch,
    /// Signer-instance generation that allocated it; older generations are
    /// tombstoned after an uncertain restore.
    pub signer_generation: Epoch,
    /// Session this record is bound to once allocated.
    pub session_id: Option<SigningSessionId>,
    /// Hash of the exact message the record was committed to.
    pub bound_message_hash: Option<Hash32>,
    /// Whether the record has been durably consumed.
    pub consumed: bool,
}

/// Durable ledger for one-time state. Implementations must be crash-safe:
/// `consume` returns only after the record is durably marked consumed.
///
///
/// How to use it: a backend calls [`Self::allocate`] when a session starts
/// and [`Self::consume`] with the exact message hash before it returns a
/// step that reveals a share; if `consume` fails it aborts without the share.
/// `oic_one_time_state_ledger::{InMemoryLedger, FileLedger}` implement it;
/// `crates/one-time-state-ledger/tests/ledger.rs` checks the contract,
/// including that two consumes of one record never both succeed.
pub trait OneTimeStateLedger: Send + Sync {
    /// Create a fresh, unconsumed record for one signing session of `key_id` at
    /// `generation`.
    fn allocate(&self, key_id: &KeyId, key_epoch: Epoch, generation: Epoch, session_id: &SigningSessionId) -> OicResult<OneTimeStateRecord>;
    /// Bind to an exact message hash and durably consume. Fails if already consumed
    /// or bound to a different message.
    fn consume(&self, record_id: &str, message_hash: Hash32) -> OicResult<()>;
    /// Look a record up; `None` when it does not exist.
    fn get(&self, record_id: &str) -> OicResult<Option<OneTimeStateRecord>>;
    /// Discard all unconsumed records of older generations (after uncertain restore).
    fn tombstone_generations_before(&self, key_id: &KeyId, generation: Epoch) -> OicResult<u64>;

    /// Bind a native replay slot `(chain, account, nonce)` to one
    /// operation, durably, before a share for that operation leaves this
    /// party. One operation signs at one nonce only.
    ///
    /// Use: in a user-party session both the user side and every validator
    /// call it with [`UserParty::nonce_slot`] and [`UserParty::operation`]
    /// right before releasing a share. Outcomes:
    /// * first claim of both the slot and the operation: binds them, `Ok`;
    /// * the same operation at the same slot again: `Ok`. This is a retry or
    ///   a fee bump (new transaction bytes for the same operation);
    /// * a different operation at an already claimed slot:
    ///   [`ErrorCode::ResourceConflict`];
    /// * an already claimed operation at any other slot, on any chain:
    ///   [`ErrorCode::ResourceConflict`];
    /// * a slot bound to a candidate digest by [`Self::claim_bound_nonce`],
    ///   even for the same operation: [`ErrorCode::ResourceConflict`]. This
    ///   claim carries no digest; claim such a slot with
    ///   [`Self::claim_bound_nonce`] and the same digest (decision D96).
    ///
    /// On an error the caller aborts without releasing a share.
    ///
    /// The default returns [`ErrorCode::UnsupportedCapability`], so a ledger
    /// without native nonce records can never co-sign for a user.
    /// `oic_one_time_state_ledger::{InMemoryLedger, FileLedger}` implement
    /// it; see the test `native_nonce_slot_binds_one_operation_and_survives_reopen`.
    fn claim_native_nonce(&self, _slot: &NativeNonceSlot, _operation: &OperationFamilyId) -> OicResult<()> {
        Err(OicError::unsupported("this ledger keeps no native nonce records"))
    }

    /// Bind a native replay slot to one operation and one candidate digest,
    /// durably, before a share for it leaves this party (Release 0 profile).
    ///
    /// Outcomes: the first claim of the slot and the operation binds them,
    /// `Ok`; the identical claim again is `Ok` with no write; another
    /// operation at the slot, the operation at another slot, another digest
    /// at the same slot, or a slot already claimed without a digest through
    /// [`Self::claim_native_nonce`] is [`ErrorCode::ResourceConflict`].
    /// The default returns [`ErrorCode::UnsupportedCapability`].
    /// `oic_one_time_state_ledger::{InMemoryLedger, FileLedger}` implement it.
    fn claim_bound_nonce(&self, _claim: &BoundNonceClaim) -> OicResult<()> {
        Err(OicError::unsupported("this ledger keeps no digest-bound nonce claims"))
    }

    /// The digest-bound claim recorded for `slot`, if any. Recovery reads it
    /// after a restart instead of claiming again.
    fn bound_nonce(&self, _slot: &NativeNonceSlot) -> OicResult<Option<BoundNonceRecord>> {
        Err(OicError::unsupported("this ledger keeps no digest-bound nonce claims"))
    }

    /// Record the signature a session completed with for `claim`, durably,
    /// before the result is delivered. The same signature again is `Ok`;
    /// another signature, or a claim this ledger does not hold, is refused
    /// ([`ErrorCode::ResourceConflict`] / [`ErrorCode::NotFound`]).
    fn record_bound_signature(&self, _claim: &BoundNonceClaim, _signature: &SignatureBytes) -> OicResult<()> {
        Err(OicError::unsupported("this ledger keeps no digest-bound nonce claims"))
    }
}

/// Ceremony output contains Class S sealed shares, not just its public descriptor.
/// ```compile_fail
/// use oic_crypto_provider::DistributedKeyResult;
/// fn encode<T: serde::Serialize>(_: &T) {}
/// fn publish(result: &DistributedKeyResult) { encode(result); }
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct DistributedKeyResult {
    /// Public key descriptor of the new key; publish and register this.
    pub descriptor: KeyDescriptor,
    /// Per-participant opaque sealed share material. Never logged.
    pub sealed_shares: Vec<(ParticipantId, Bytes)>,
}

impl fmt::Debug for DistributedKeyResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DistributedKeyResult([REDACTED])")
    }
}

/// A participant-local backend instance. One instance holds at most one
/// participant's share for a key; it never sees other shares.
///
///
/// How to use it: read [`Self::capabilities`]; run
/// [`Self::generate_distributed_key`] once per key and give each participant's
/// instance its sealed share with [`Self::load_share`]; for each authorized
/// payload call [`Self::start_signing_session`] on every signer, exchange
/// [`PeerMessage`]s through [`Self::advance_protocol`] until each returns a
/// share, combine them with [`Self::aggregate`], and check the result with
/// [`Self::verify_result`]. The signer crate (`oic_signer`) drives this
/// sequence; `crates/crypto-provider-dev/tests/dev_provider.rs`,
/// `crates/crypto-provider-frost-ed25519/tests/frost_provider.rs` and
/// `crates/crypto-provider-cggmp24-secp256k1/tests/cggmp_provider.rs` show it
/// for each backend.
pub trait CryptoProvider: Send + Sync {
    /// What this backend supports; absence is denial.
    fn capabilities(&self) -> BackendDescriptor;

    /// Run (or simulate in-process for development) a distributed key generation.
    fn generate_distributed_key(&self, ceremony: &KeygenCeremony) -> OicResult<DistributedKeyResult>;

    /// Load this participant's sealed share for a key.
    fn load_share(&self, descriptor: &KeyDescriptor, participant: &ParticipantId, sealed: &Bytes) -> OicResult<()>;

    /// Begin a signing session for exactly one authorized payload. Returns the
    /// first outbound messages and the one-time state record allocated.
    fn start_signing_session(
        &self,
        session_id: &SigningSessionId,
        key_id: &KeyId,
        payload: &NativeSigningPayload,
        participants: &[ParticipantId],
        ledger: &dyn OneTimeStateLedger,
        signer_generation: Epoch,
    ) -> OicResult<ProtocolStep>;

    /// Begin a signing session for a user's super wallet key
    /// `X_u = A_u + X_net + tau_u*G` (see [`user_share`]), where this
    /// instance holds a share of the network key `key_id` (`x_net`) and the
    /// user holds `a_u`.
    ///
    /// Call sequence: the user has registered `A_u` with this instance (a
    /// backend-specific call with a proof of knowledge); the coordinator then
    /// calls this on each of `t` or more validators and starts the user side
    /// with the same `session_id`, payload, validator set and
    /// [`UserParty::nonce_slot`]; from there the session runs through
    /// [`CryptoProvider::advance_protocol`] and [`CryptoProvider::aggregate`]
    /// like [`CryptoProvider::start_signing_session`].
    ///
    /// Preconditions: `payload.required_key_id == user.key.key_id()` and the
    /// payload scheme is `user.key.scheme`. `participants` lists the
    /// validators and `user.participant`; without the user party the backend
    /// refuses unless the user opted in to network delegation. Before any
    /// share leaves, the backend claims `(user.nonce_slot, user.operation)`
    /// with [`OneTimeStateLedger::claim_native_nonce`] and consumes its
    /// one-time record.
    ///
    /// The default returns [`ErrorCode::UnsupportedCapability`]: backends
    /// without user-share support never sign for a user key.
    /// FROST Ed25519 implements it (test
    /// `user_plus_any_three_of_five_validators_sign_for_the_user_address` in
    /// `oic-crypto-provider-frost-ed25519`).
    #[allow(clippy::too_many_arguments)]
    fn start_user_signing_session(
        &self,
        _session_id: &SigningSessionId,
        _key_id: &KeyId,
        _payload: &NativeSigningPayload,
        _participants: &[ParticipantId],
        _user: &UserParty,
        _ledger: &dyn OneTimeStateLedger,
        _signer_generation: Epoch,
    ) -> OicResult<ProtocolStep> {
        Err(OicError::unsupported("backend does not support a user party"))
    }

    /// Begin a signing session like [`Self::start_signing_session`], but for
    /// the child key of `key_id` that `derivation` names (D112, see
    /// [`derivation`]): this instance signs with its share plus the public
    /// tweak, and [`Self::aggregate`] verifies under
    /// [`Self::derived_public_key`]. The one-time record, nonce and set
    /// checks are those of a plain session.
    ///
    /// The default returns [`ErrorCode::UnsupportedCapability`]. No backend
    /// implements it yet: FROST Ed25519 and cggmp24 secp256k1 keep the
    /// default until they sign and verify under the derived key, so a child
    /// key from [`KeyDerivation::child_public_key`] is not yet a signing
    /// identity.
    #[allow(clippy::too_many_arguments)]
    fn start_derived_signing_session(
        &self,
        _session_id: &SigningSessionId,
        _key_id: &KeyId,
        _derivation: &KeyDerivation,
        _payload: &NativeSigningPayload,
        _participants: &[ParticipantId],
        _ledger: &dyn OneTimeStateLedger,
        _signer_generation: Epoch,
    ) -> OicResult<ProtocolStep> {
        Err(OicError::unsupported("backend signs with no derived child keys"))
    }

    /// The child public key of the loaded key `key_id` for `derivation`.
    /// The default returns [`ErrorCode::UnsupportedCapability`]; no backend
    /// implements it yet (see [`Self::start_derived_signing_session`]).
    fn derived_public_key(&self, _key_id: &KeyId, _derivation: &KeyDerivation) -> OicResult<PublicKey> {
        Err(OicError::unsupported("backend signs with no derived child keys"))
    }

    /// The address key `X_u` of a user registered under the network key
    /// `network_key_id` (scheme `user.scheme`).
    ///
    /// Use: a signer calls it after loading the network key, builds the
    /// user's descriptor with [`user_key_descriptor`], and from then on
    /// verifies envelopes for that descriptor (`oic_signer::Signer::load_user_key`).
    /// The default returns [`ErrorCode::UnsupportedCapability`]; FROST
    /// Ed25519 implements it and returns `NotFound` for an unregistered user.
    fn user_address_key(&self, _network_key_id: &KeyId, _user: &UserKeyId) -> OicResult<PublicKey> {
        Err(OicError::unsupported("backend holds no user-share keys"))
    }

    /// Feed one authenticated peer message. The backend MUST consume its
    /// one-time record via `ledger` before returning a step that reveals a
    /// signature share.
    fn advance_protocol(
        &self,
        session_id: &SigningSessionId,
        message: &PeerMessage,
        ledger: &dyn OneTimeStateLedger,
    ) -> OicResult<ProtocolStep>;

    /// Abort a session that will not finish: its one-time state is wiped and
    /// it never produces a share afterwards. Records already consumed, and
    /// native nonce claims, stay spent. `NotFound` for an unknown session.
    /// The default returns [`ErrorCode::UnsupportedCapability`].
    fn abort_session(&self, _session_id: &SigningSessionId, _reason: &str) -> OicResult<()> {
        Err(OicError::unsupported("backend cannot abort a session"))
    }

    /// Aggregate shares into a final signature. Only for backends whose
    /// descriptor declares aggregation is a public (non-secret) operation.
    fn aggregate(&self, session_id: &SigningSessionId, shares: &[(ParticipantId, Bytes)]) -> OicResult<SignatureBytes>;

    /// Verify a signature against a public key under the backend's scheme.
    fn verify_result(&self, public_key: &PublicKey, payload: &NativeSigningPayload, signature: &SignatureBytes) -> OicResult<()>;

    /// Re-share the same key to fresh shares. Call only when
    /// `capabilities().supports_refresh`; the default refuses with
    /// `UnsupportedCapability`.
    fn refresh_shares(&self, _ceremony: &KeygenCeremony) -> OicResult<DistributedKeyResult> {
        Err(OicError::unsupported("backend does not declare share refresh"))
    }

    /// Recover or replace shares under an explicit recovery profile. Call only
    /// when `capabilities().supports_recover_or_replace`; the default refuses
    /// with `UnsupportedCapability`. It never exports a whole key.
    fn recover_or_replace(&self, _ceremony: &KeygenCeremony) -> OicResult<DistributedKeyResult> {
        Err(OicError::unsupported("backend does not declare recover/replace"))
    }
}

impl fmt::Display for BackendDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{} [{:?}] {:?}", self.backend_id, self.pinned_version, self.scheme, self.topology)
    }
}

/// Validate that a ceremony is compatible with the declared topology. The
/// signer calls this before any keygen; a backend may also call it.
///
///
/// Refuses with `UnsupportedCapability` when `threshold`-of-`participants`
/// does not fit the descriptor's [`ThresholdTopology`]: a threshold backend
/// outside its bounds, an all-participants backend asked for fewer than all,
/// or a development single-key backend asked for anything but 1-of-1.
/// Tests: `topology_rejects_threshold_configs` (dev provider) and
/// `topology_rejects_1_of_1_and_oversize` (FROST).
pub fn check_topology(desc: &BackendDescriptor, participants: usize, threshold: u16) -> OicResult<()> {
    let n = u16::try_from(participants).map_err(|_| OicError::invalid_request("too many participants"))?;
    match desc.topology {
        ThresholdTopology::Threshold { max_participants, min_threshold } => {
            if n > max_participants || threshold < min_threshold || threshold > n || threshold == 0 {
                return Err(OicError::unsupported(format!(
                    "backend {} supports threshold {min_threshold}..=n with n<={max_participants}; requested {threshold}-of-{n}",
                    desc.backend_id
                )));
            }
            Ok(())
        }
        ThresholdTopology::AllParticipants { participants: p } => {
            if n != p || threshold != p {
                return Err(OicError::unsupported(format!(
                    "backend {} requires all {p} participants; it MUST NOT be exposed as {threshold}-of-{n}",
                    desc.backend_id
                )));
            }
            Ok(())
        }
        ThresholdTopology::SingleKeyDevelopmentOnly => {
            if threshold != 1 || n != 1 {
                return Err(OicError::unsupported(format!(
                    "backend {} is single-key development-only; it provides no threshold security and cannot be exposed as {threshold}-of-{n}",
                    desc.backend_id
                )));
            }
            Ok(())
        }
    }
}
