//! # oic-service-coordinator
//!
//! The untrusted MPC coordinator of RFC 0001 §1.1: it delivers protocol
//! messages and assembles results, and must possess neither policy override
//! nor share storage. It may be compromised without bypassing anything:
//! the authorization-state authority re-checks every reservation and
//! release (§5.4), and every signer independently re-verifies the envelope
//! and withholds its share until the authority's release receipt for that
//! exact envelope and session is presented. The coordinator's job is to make
//! the honest path complete and to record, conservatively, what happened.
//!
//! ## [`Coordinator::execute`]
//!
//! 1. A decision other than `Allow` fails (`ApprovalRequired` /
//!    `PolicyDenied`) without touching the authority.
//! 2. Static preparation: adapter, backend driver ([`driver_for`]),
//!    participant endpoints, a fresh UUID signer session id, and the
//!    envelope body ([`oic_service_builder::envelope_body`]).
//!    With an [`AttestationGate`] installed, the gate must pass for that body
//!    (RFC 0003 §5.1 verification attestations); otherwise the job is refused
//!    before anything is reserved.
//! 3. `Authority::reserve` with the matched rule's exposure limits; the
//!    Reserved receipt completes the envelope. Lifecycle `RESERVED`.
//! 4. Every participant opens its session (and re-verifies everything);
//!    round-1 messages are relayed and the share-round messages delivered,
//!    which signers buffer. Messages a signer sends in reply to a delivery
//!    (multi-round backends such as cggmp24) are routed by the driver's
//!    [`BackendDriver::relay_reply`] until nothing is left to deliver, at
//!    most [`MAX_PRE_RELEASE_DELIVERIES`]. Lifecycle `AUTHORIZED`.
//! 5. `Authority::release` with a fresh freshness context. Lifecycle
//!    `ISSUANCE_COMMITTED`: from here on a signature may exist.
//! 6. The release receipt — exactly the one the authority returned — goes to
//!    every participant, which must answer with exactly one share or
//!    signature (`Waiting` steps from buffered messages that did not
//!    complete the round are skipped); their outputs are aggregated on one
//!    participant;
//!    the adapter assembles and verifies the signed transaction, and the
//!    signature is ordered at the authority with
//!    [`AuthorityEndpoint::record_signature`] (locally or over channel 12).
//!    Lifecycle `SIGNATURE_OBSERVED`, at the authority and in the local log.
//!
//! ## Super wallet user keys (not audited; never use with real funds)
//!
//! For a user key (`oic_crypto_provider::user_key_descriptor`) the job's
//! participant set must hold the user party `sw-user:<root>` and at least
//! `t` validators (exactly `t` on cggmp24); [`FrostUserDriver`] and
//! [`Cggmp24Secp256k1UserDriver`] refuse anything else before reservation.
//! For FROST (Ed25519, and BIP-340 Taproot with local validators) the user
//! party is a [`UserSignerEndpoint`], which needs the
//! user's passkey approval of that exact session; for threshold ECDSA it is
//! a [`Cggmp24UserSignerEndpoint`], and every cggmp24 round of the user goes
//! through the driver like a validator's. With in-process
//! validators every message goes through the driver. With networked FROST
//! validators the user's public round-1 message travels in each core's open
//! request ([`SignerEndpoint::open_user_session`]) and each core's round-1
//! message comes back to the user; the [`Issuance`] carries a
//! [`UserCoSign`]: the validators' identity-attested round-1 commitments and
//! the signing package, which [`UserCoSign::verify`] checks against the
//! roster's identity keys. With networked cggmp24 validators the cores
//! exchange their own rounds over the network, and every message to or from
//! the user is relayed by the coordinator
//! ([`SignerEndpoint::open_user_relay`], [`SignerEndpoint::user_relay`])
//! until every core is prepared or [`RELAYED_USER_PREPARE_TIMEOUT`] passes;
//! cggmp24 issuances carry no [`UserCoSign`] (each round message is
//! identity-signed instead).
//!
//! ## Failure semantics (§5.4, §12.2)
//!
//! * Any failure before `release` succeeds: every opened session is
//!   aborted, the reservation is aborted (`abort_before_issuance`, which
//!   releases its exposure and locks), lifecycle `ABORTED_BEFORE_ISSUANCE`,
//!   and the original error is returned.
//! * Any failure after `release` succeeded: the reservation is NOT aborted
//!   (its exposure stays outstanding until chain evidence resolves it),
//!   lifecycle `ISSUANCE_UNKNOWN`, and `IssuanceUncertain` is returned naming
//!   the reservation and the signer session.
//! * Identifiable abort: when a backend names misbehaving participants
//!   (`ErrorCode::MisbehavingParticipant`, `OicError::culprits`), the
//!   returned error and the lifecycle transition's recorded error carry the
//!   culprits. Before release this is the abort path above. After release
//!   (a bad signature share at aggregation) every participant's session is
//!   aborted, the culprits are rechecked from the relayed transcript when
//!   [`SigningCoordinator::with_participant_identities`] is set and the
//!   backend supports it (cggmp24; FROST with identity-signed shares, once
//!   [`SigningCoordinator::with_frost_public_package`] is set), and the
//!   candidate is recorded `ISSUANCE_UNKNOWN` with the exposure retained.
//!   Sign again in a new job whose participant set
//!   [`SigningCoordinator::retry_participants`] picked: it leaves proven
//!   culprits out.
//! * Non-responsive participants (`OicError::unresponsive`): a participant
//!   whose call fails unreachable (`AuthorityUnavailable`), or whose call
//!   began before the envelope's signed `issuance_deadline` and ended at or
//!   after it, is named as unresponsive in the returned and recorded error.
//!   This is weaker than a culprit: silence can come from the network, so
//!   it only orders the next attempt's signers
//!   ([`SigningCoordinator::retry_participants`] puts them last) and never
//!   excludes anyone.
//! * The coordinator process stops mid-job: on restart, construct the
//!   coordinator over the same durable [`OperationStore`] and call
//!   [`SigningCoordinator::recover`] before new jobs. It applies the two
//!   rules above to every candidate the log shows in flight: before release
//!   it aborts and frees the exposure, after release it records
//!   `ISSUANCE_UNKNOWN`. `oic-service-local-stack` does this at startup.
//!
//! ## How to use it
//!
//! Build a [`SigningCoordinator`] with [`SigningCoordinator::new`] over the
//! authority (the local `Authority` or an `AuthorityRpcClient`), one
//! [`SignerEndpoint`] per participant ([`InProcessSigner`] in-process), the
//! chain adapters, a clock and an [`OperationStore`]. Call
//! [`SigningCoordinator::recover`] once, then [`SigningCoordinator::execute`]
//! with a [`SigningJob`] whose evaluation is `Allow`, and hand
//! [`Issuance::signed`] to the broadcaster. `tests/coordinator.rs` shows every
//! backend end to end (`evm_erc20_end_to_end_*`, `solana_frost_2_of_3_*`,
//! `evm_cggmp24_2_of_3_*`) and each failure rule above (the `a_` to `e_`
//! cases, `lost_authority_release_reply_*` and `coordinator_restart_*`).

mod driver;
mod endpoint;
mod store;
mod user;

pub use driver::*;
pub use endpoint::*;
pub use store::*;
pub use user::*;

use oic_adapter_api::{ChainAdapter, ChainProfile, VerifiedSignedTransaction};
use oic_authorization_state::{Authority, Clock, ReleaseRequest, ReserveRequest, SignatureObservation};
use oic_crypto_provider::{user_key_network, user_participant_id, ProtocolStep, UserKeyId};
use oic_crypto_provider_frost_ed25519::user_share::{CoSignRecord, USER_PROTOCOL_VERSION};
use oic_crypto_provider_frost_secp256k1_tr::user_share::CoSignRecord as TaprootCoSignRecord;
use oic_domain_types::*;
use oic_policy_kernel::{policy_hash, Decision};
use oic_service_authority_rpc::AuthorityEndpoint;
use oic_service_builder::{envelope_body, signing_materials, BuiltCandidate, Evaluation};
use oic_signer::envelope_body_hash;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

/// One backend session of a job: the envelope's own session for a single
/// payload, or one payload session per payload (RFC 0001 §3.3).
struct PayloadRun {
    session_id: SigningSessionId,
    payload: NativeSigningPayload,
    /// Every message delivered before release (what
    /// [`BackendDriver::attribute`] reads; empty for networked endpoints).
    transcript: Vec<oic_crypto_provider::PeerMessage>,
}

/// What post-release identifiable abort needs from the pre-release phase.
struct Attribution<'a> {
    driver: &'a dyn BackendDriver,
    materials: &'a oic_signer::SigningMaterials,
}

/// Upper bound on messages the coordinator delivers before release in one
/// session; a 16-signer cggmp24 session needs 1,200.
pub const MAX_PRE_RELEASE_DELIVERIES: usize = 4096;

/// How long a relayed (cggmp24) user session with networked validators may
/// take to prepare before the coordinator gives up and aborts it.
pub const RELAYED_USER_PREPARE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

/// One authorized candidate to sign.
#[derive(Clone, Debug)]
///
/// Fill it from the builder's output: `built` and `evaluation` from
/// `oic_service_builder::build` and `evaluate`, with the same `policy` and
/// `grants`.
pub struct SigningJob {
    /// The built and re-verified candidate.
    pub built: BuiltCandidate,
    /// The candidate's chain profile; its adapter must be registered.
    pub profile: ChainProfile,
    /// The policy the candidate was built and evaluated under.
    pub policy: PolicyBundle,
    /// The approval grants the evaluation counted; bound into the envelope.
    pub grants: Vec<ApprovalGrant>,
    /// Must be `Allow`.
    pub evaluation: Evaluation,
    /// The signers to use, in envelope order; each needs a registered
    /// [`SignerEndpoint`]. Its size must meet the key's threshold (cggmp24
    /// needs exactly the threshold).
    pub participant_set: Vec<ParticipantId>,
    /// Latest time the authority may release the reservation.
    pub issuance_deadline: UnixSeconds,
}

/// A completed issuance: returned by [`SigningCoordinator::execute`].
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Issuance {
    /// The complete envelope every signer verified.
    pub envelope: AuthorizationEnvelope,
    /// The authority's release receipt the signers were shown.
    pub release_receipt: AuthorityReceipt,
    /// The authority's record of the issuance.
    pub issuance_record: IssuanceRecord,
    /// The adapter-verified signed transaction, ready for the broadcaster.
    pub signed: VerifiedSignedTransaction,
    /// For a FROST super wallet user key: which validators co-signed with
    /// the user; `None` for every other key, cggmp24 user keys included.
    #[serde(default)]
    pub co_sign: Option<UserCoSign>,
}

/// Who co-signed one super wallet user session (not audited; never use
/// with real funds): the validators' identity-attested round-1 commitments
/// and the FROST signing package that produced the signature, in the
/// suite the user key signs with.
///
/// Use: `co_sign.verify(&identities)` with the roster's validator identity
/// keys returns the validators that took part and fails if any attestation,
/// commitment or package participant does not match.
///
/// Serialized externally tagged (`{"Ed25519": {...}}`); an untagged
/// `{"record", "signing_package"}` object, as stored before Taproot co-sign
/// records existed, decodes as [`UserCoSign::Ed25519`].
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub enum UserCoSign {
    /// FROST Ed25519 (`frost-ed25519`) user key.
    Ed25519 {
        /// The validators' identity-attested round-1 commitments.
        record: CoSignRecord,
        /// The serialized FROST signing package the signature was produced from.
        signing_package: Bytes,
    },
    /// FROST BIP-340 Taproot (`frost-secp256k1-tr`) user key.
    Taproot {
        /// The validators' identity-attested round-1 commitments.
        record: TaprootCoSignRecord,
        /// The serialized FROST signing package the signature was produced from.
        signing_package: Bytes,
    },
}

impl<'de> serde::Deserialize<'de> for UserCoSign {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(serde::Deserialize)]
        enum Tagged {
            Ed25519 { record: CoSignRecord, signing_package: Bytes },
            Taproot { record: TaprootCoSignRecord, signing_package: Bytes },
        }
        #[derive(serde::Deserialize)]
        #[serde(untagged)]
        enum Wire {
            Tagged(Tagged),
            Legacy { record: CoSignRecord, signing_package: Bytes },
        }
        Ok(match Wire::deserialize(deserializer)? {
            Wire::Tagged(Tagged::Ed25519 { record, signing_package }) | Wire::Legacy { record, signing_package } => UserCoSign::Ed25519 { record, signing_package },
            Wire::Tagged(Tagged::Taproot { record, signing_package }) => UserCoSign::Taproot { record, signing_package },
        })
    }
}

impl UserCoSign {
    /// Check every attestation against `identities` (participant → Ed25519
    /// identity public key) and the signing package; return the validators
    /// that co-signed.
    pub fn verify(&self, identities: &BTreeMap<ParticipantId, [u8; 32]>) -> OicResult<Vec<ParticipantId>> {
        match self {
            UserCoSign::Ed25519 { record, signing_package } => record.verify(identities, signing_package),
            UserCoSign::Taproot { record, signing_package } => record.verify(identities, signing_package),
        }
    }
}

/// Existing in-process authority API, preserved for API/broadcaster callers.
pub type Coordinator<S> = SigningCoordinator<Authority<S>>;

/// The same issuance flow with either a local or authenticated RPC authority.
pub struct SigningCoordinator<A: AuthorityEndpoint + ?Sized> {
    authority: Arc<A>,
    signers: BTreeMap<ParticipantId, Arc<dyn SignerEndpoint>>,
    adapters: BTreeMap<AdapterId, Arc<dyn ChainAdapter>>,
    clock: Arc<dyn Clock>,
    store: Arc<dyn OperationStore>,
    attestation: Option<Arc<dyn AttestationGate>>,
    identities: BTreeMap<ParticipantId, [u8; 32]>,
    /// FROST network public key packages by key id and key epoch: a refresh
    /// changes every verifying share, so each epoch has its own package.
    frost_public_packages: BTreeMap<(KeyId, Epoch), Bytes>,
    users: Option<Arc<dyn UserEndpoints>>,
}

/// Fields shared by every transition of one job.
struct JobRecord {
    family: OperationFamilyId,
    candidate_id: CandidateId,
    candidate_revision: u32,
    session_id: SigningSessionId,
    reservation_id: ReservationId,
    envelope_body_hash: Hash32,
}

/// Latest values recorded for one candidate revision, folded by `recover`.
#[derive(Default)]
struct JobRecordParts {
    state: Option<LifecycleState>,
    session_id: Option<SigningSessionId>,
    reservation_id: Option<ReservationId>,
    envelope_body_hash: Option<Hash32>,
    issuance_id: Option<IssuanceId>,
}

/// What [`SigningCoordinator::recover`] did to one in-flight candidate.
///
/// Read `to` for the lifecycle now recorded in the operation store; `to ==
/// from` with `error: Some(_)` means nothing changed and a later `recover`
/// call retries the candidate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveredCandidate {
    /// The candidate's operation family.
    pub family: OperationFamilyId,
    /// The candidate id.
    pub candidate_id: CandidateId,
    /// The candidate revision.
    pub candidate_revision: u32,
    /// State the previous process left the candidate in.
    pub from: LifecycleState,
    /// State recorded by recovery.
    pub to: LifecycleState,
    /// Why the candidate could not be moved, if it was not.
    pub error: Option<OicError>,
}

fn uncertain(reservation_id: &ReservationId, session_id: &SigningSessionId, cause: &OicError) -> OicError {
    let mut e = OicError::new(
        ErrorCode::IssuanceUncertain,
        format!("issuance uncertain for reservation {reservation_id}, signer session {session_id}: {:?}: {}", cause.code, cause.detail),
    )
    .with_culprits(cause.culprits.iter().cloned())
    .with_unresponsive(cause.unresponsive.iter().cloned());
    if cause.culprits_confirmed {
        e = e.with_confirmed_culprits();
    }
    e
}

fn with_note(mut e: OicError, note: Option<String>) -> OicError {
    if let Some(n) = note {
        e.detail = format!("{}; {n}", e.detail);
    }
    e
}

/// Rolling limits the authority derives for `claims` under `rule`: every
/// asset outflow in the rule's asset scope gets every rolling limit.
/// The co-sign record of a user session from its round-1 messages and the
/// package the driver built for it.
fn co_sign(
    session_id: &SigningSessionId,
    network: &KeyId,
    party: &oic_crypto_provider::UserParty,
    payload: &NativeSigningPayload,
    backend_id: &str,
    round1: &Round1,
    round2: &[Delivery],
) -> OicResult<UserCoSign> {
    let messages: Vec<_> = round1.values().flatten().cloned().collect();
    let message = payload.message_or_digest.as_slice();
    let signing_package = round2.first().map(|d| d.message.payload.clone()).ok_or_else(|| OicError::internal("the driver built no signing package"))?;
    match backend_id {
        oic_crypto_provider_frost_ed25519::BACKEND_ID => Ok(UserCoSign::Ed25519 { record: CoSignRecord::collect(session_id, network, party, message, &messages)?, signing_package }),
        oic_crypto_provider_frost_secp256k1_tr::suite::BACKEND_ID => {
            Ok(UserCoSign::Taproot { record: TaprootCoSignRecord::collect(session_id, network, party, message, &messages)?, signing_package })
        }
        other => Err(OicError::internal(format!("no co-sign record for backend {other}"))),
    }
}

fn exposure_limits(rule: &PolicyRule, claims: &ResourceClaims) -> Vec<(AssetId, ExposureLimit)> {
    let assets: BTreeSet<&AssetId> = claims.asset_outflows.iter().map(|o| &o.asset_id).collect();
    let mut out = Vec::new();
    for a in assets.into_iter().filter(|a| rule.assets.is_empty() || rule.assets.contains(a)) {
        for l in &rule.rolling_limits {
            out.push((a.clone(), l.clone()));
        }
    }
    out
}

impl<A: AuthorityEndpoint + ?Sized> SigningCoordinator<A> {
    /// Endpoints are keyed by their participant id and adapters by their
    /// manifest id; duplicates are refused with `InvalidRequest`. Nothing is
    /// recovered here: call [`Self::recover`] next.
    pub fn new(
        authority: Arc<A>,
        signers: Vec<Arc<dyn SignerEndpoint>>,
        adapters: Vec<Arc<dyn ChainAdapter>>,
        clock: Arc<dyn Clock>,
        store: Arc<dyn OperationStore>,
    ) -> OicResult<Self> {
        let mut by_participant = BTreeMap::new();
        for s in signers {
            let p = s.participant_id();
            if by_participant.insert(p.clone(), s).is_some() {
                return Err(OicError::invalid_request(format!("two signer endpoints for participant {p}")));
            }
        }
        let mut by_adapter = BTreeMap::new();
        for a in adapters {
            let id = a.manifest().adapter_id;
            if by_adapter.insert(id.clone(), a).is_some() {
                return Err(OicError::invalid_request(format!("two adapters with id {id}")));
            }
        }
        Ok(SigningCoordinator { authority, signers: by_participant, adapters: by_adapter, clock, store, attestation: None, identities: BTreeMap::new(), frost_public_packages: BTreeMap::new(), users: None })
    }

    /// Look up user parties that have no endpoint from [`Self::new`] in
    /// `users` (see [`UserEndpoints`]); an endpoint from `new` always wins.
    ///
    /// Verify: `cargo test -p oic-service-api --test http_flow user_key`
    pub fn with_user_endpoints(mut self, users: Arc<dyn UserEndpoints>) -> Self {
        self.users = Some(users);
        self
    }

    /// Give the coordinator every participant's Ed25519 identity public key
    /// (the key that signs its protocol messages, for cggmp24 the one set
    /// with `Cggmp24Secp256k1Provider::set_identity_key`).
    ///
    /// With them, when aggregation fails with `MisbehavingParticipant`, the
    /// coordinator recomputes the culprits itself from the messages it
    /// relayed ([`BackendDriver::attribute`]) instead of trusting the
    /// aggregating signer, and records which it did. Without them, or for a
    /// backend without coordinator-side attribution (FROST), it records the
    /// aggregator's report, marked as such.
    pub fn with_participant_identities(mut self, identities: BTreeMap<ParticipantId, [u8; 32]>) -> Self {
        self.identities = identities;
        self
    }

    /// Give the coordinator the FROST public key package of a network key
    /// (`FrostProvider::network_public_package`; public data, no secret).
    ///
    /// With it and [`Self::with_participant_identities`], when aggregation
    /// fails with `MisbehavingParticipant`, the coordinator checks every
    /// identity-signed signature share itself against the signing package it
    /// relayed and each sender's verifying share, so the culprits it records
    /// are confirmed by the coordinator, not only reported by the aggregating
    /// signer. Not for user keys (their ad-hoc package is not public) and not
    /// for networked signers, which build the signing package among
    /// themselves: there the aggregator's report stays marked as unchecked.
    ///
    /// The package is bound to `key_epoch`: a session at another epoch of
    /// the key (after a refresh or repair) finds no package and keeps the
    /// aggregator's report marked unchecked, instead of checking honest
    /// shares against the retired epoch's verifying shares, which would blame
    /// their senders. Add the new epoch's package once it is enrolled.
    pub fn with_frost_public_package(mut self, key_id: KeyId, key_epoch: Epoch, package: Bytes) -> Self {
        self.frost_public_packages.insert((key_id, key_epoch), package);
        self
    }

    /// Require `gate` to pass before every reservation; see [`AttestationGate`].
    pub fn with_attestation_gate(mut self, gate: Arc<dyn AttestationGate>) -> Self {
        self.attestation = Some(gate);
        self
    }

    /// The lifecycle log this coordinator appends to; read it to show an
    /// operation's history.
    pub fn store(&self) -> &Arc<dyn OperationStore> {
        &self.store
    }

    /// The authority seam this coordinator reserves and releases through.
    pub fn authority(&self) -> &Arc<A> {
        &self.authority
    }

    /// Reconcile every candidate a previous coordinator process left in
    /// flight (RFC 0003 §10, "coordinator crashes mid-session").
    ///
    /// Call it once after constructing the coordinator over a durable
    /// [`OperationStore`] and before accepting new jobs, the same way
    /// `Broadcaster::recover` runs at startup:
    ///
    /// 1. For every family in the store, take each candidate revision's
    ///    latest recorded state.
    /// 2. `RESERVED` or `AUTHORIZED` (crashed before release): every
    ///    configured signer endpoint is told to abort the session (endpoints
    ///    that never opened it, or lost it in the crash, may refuse; that is
    ///    ignored because no release receipt exists for it), then
    ///    `abort_before_issuance` releases the exposure and the candidate is
    ///    recorded `ABORTED_BEFORE_ISSUANCE`. If the authority answers
    ///    `IssuanceUncertain`, the release committed before the crash and
    ///    the candidate is recorded `ISSUANCE_UNKNOWN`. A `Conflict` means the
    ///    reservation was already aborted (for example by the authority's
    ///    approval-expiry sweep) and is recorded `ABORTED_BEFORE_ISSUANCE`.
    /// 3. `ISSUANCE_COMMITTED` (crashed after release, before a signature
    ///    was observed): recorded `ISSUANCE_UNKNOWN`; the exposure stays
    ///    reserved until chain evidence resolves it.
    ///
    /// Every other state is left alone. A reservation committed by the
    /// authority whose `RESERVED` transition never reached the store is not
    /// visible here; the authority's approval-expiry sweep
    /// (`oic_authorization_state::spawn_approval_expiry_sweep`) releases it
    /// once its issuance deadline passes.
    ///
    /// Returns one [`RecoveredCandidate`] per candidate it changed. An
    /// authority or store error for one candidate is returned in that entry's
    /// `error` and the candidate keeps its state, so calling `recover` again
    /// retries it. See the `coordinator_restart_*` tests in
    /// `tests/coordinator.rs`.
    pub fn recover(&self) -> Vec<RecoveredCandidate> {
        let mut out = Vec::new();
        for family in self.store.families() {
            let transitions = self.store.transitions(&family);
            let mut latest: BTreeMap<(CandidateId, u32), JobRecordParts> = BTreeMap::new();
            for t in &transitions {
                let e = latest.entry((t.candidate_id.clone(), t.candidate_revision)).or_default();
                e.state = Some(t.state);
                e.session_id = t.session_id.clone().or(e.session_id.take());
                e.reservation_id = t.reservation_id.clone().or(e.reservation_id.take());
                e.envelope_body_hash = t.envelope_body_hash.or(e.envelope_body_hash);
                e.issuance_id = t.issuance_id.clone().or(e.issuance_id.take());
            }
            for ((candidate_id, candidate_revision), parts) in latest {
                let Some(from) = parts.state.filter(|s| matches!(s, LifecycleState::Reserved | LifecycleState::Authorized | LifecycleState::IssuanceCommitted)) else {
                    continue;
                };
                let (Some(session_id), Some(reservation_id), Some(envelope_body_hash)) = (parts.session_id, parts.reservation_id, parts.envelope_body_hash) else {
                    continue;
                };
                let job = JobRecord { family: family.clone(), candidate_id, candidate_revision, session_id, reservation_id, envelope_body_hash };
                let (to, cause) = if from == LifecycleState::IssuanceCommitted {
                    (LifecycleState::IssuanceUnknown, None)
                } else {
                    for ep in self.signers.values() {
                        let _ = ep.abort(&job.session_id);
                    }
                    match self.authority.abort_before_issuance(&job.reservation_id) {
                        Ok(_) => (LifecycleState::AbortedBeforeIssuance, None),
                        Err(e) if e.code == ErrorCode::IssuanceUncertain => (LifecycleState::IssuanceUnknown, Some(e)),
                        Err(e) if e.code == ErrorCode::Conflict => (LifecycleState::AbortedBeforeIssuance, Some(e)),
                        Err(e) => {
                            out.push(RecoveredCandidate { family: job.family, candidate_id: job.candidate_id, candidate_revision, from, to: from, error: Some(e) });
                            continue;
                        }
                    }
                };
                let crashed = OicError::new(ErrorCode::IssuanceUncertain, format!("coordinator restarted with this candidate in {from:?}"));
                let error = self.record(&job, to, parts.issuance_id, None, Some(cause.unwrap_or(crashed))).err();
                let to = if error.is_some() { from } else { to };
                out.push(RecoveredCandidate { family: job.family, candidate_id: job.candidate_id, candidate_revision, from, to, error });
            }
        }
        out
    }

    fn record(&self, job: &JobRecord, state: LifecycleState, issuance_id: Option<IssuanceId>, signed_tx_id: Option<ChainTxId>, error: Option<OicError>) -> OicResult<()> {
        self.store.append(Transition {
            operation_family_id: job.family.clone(),
            candidate_id: job.candidate_id.clone(),
            candidate_revision: job.candidate_revision,
            state,
            at: self.clock.now(),
            session_id: Some(job.session_id.clone()),
            reservation_id: Some(job.reservation_id.clone()),
            envelope_body_hash: Some(job.envelope_body_hash),
            issuance_id,
            signed_tx_id,
            error,
        })
    }

    /// Run one call to participant `p` and, when the call shows `p` did not
    /// deliver, name it in [`OicError::unresponsive`]: a weaker finding than
    /// a culprit, because silence can come from the network and proves
    /// nothing about the participant.
    ///
    /// `p` is named when its call fails `AuthorityUnavailable` (the
    /// signer network could not reach it, or it timed out); and, with
    /// `deadline` set, when the call began before the session's signed
    /// deadline (`envelope.body.issuance_deadline`, the one every signer
    /// enforces) and returned at or after it, whether it failed or, with
    /// `strict`, succeeded: a pre-release answer that late is refused as
    /// `SessionRejected`, since the session is dead. A misbehaviour finding is
    /// never turned into silence.
    fn timed<T>(&self, deadline: Option<UnixSeconds>, p: &ParticipantId, strict: bool, call: impl FnOnce() -> OicResult<T>) -> OicResult<T> {
        let started = self.clock.now();
        let out = call();
        let ended = self.clock.now();
        let late = deadline.is_some_and(|d| started < d && ended >= d);
        match out {
            Ok(_) if late && strict => {
                Err(OicError::new(ErrorCode::SessionRejected, format!("{p} answered after the signed session deadline")).with_unresponsive([p.clone()]))
            }
            Ok(v) => Ok(v),
            // Whatever an endpoint says about its own evidence stays an
            // accusation: only this coordinator marks culprits confirmed.
            Err(mut e) => {
                e.culprits_confirmed = false;
                if e.code != ErrorCode::MisbehavingParticipant && e.culprits.is_empty() && (e.code == ErrorCode::AuthorityUnavailable || late) {
                    e = e.with_unresponsive([p.clone()]);
                }
                Err(e)
            }
        }
    }

    /// The signers for a retry of `family`'s operation: `candidates` minus
    /// every participant a recorded attempt of the family proved
    /// misbehaving (`culprits` of an error with `culprits_confirmed`, that
    /// is, ones the coordinator checked from signed evidence), with the
    /// rest moved behind the others: participants that were unresponsive in
    /// the latest attempt, and participants only accused by an unchecked
    /// report (an aggregating signer's word). Cut to the number the key needs.
    ///
    /// Use it before building the retry job's `participant_set`. It keeps a
    /// super wallet user key's user party (it is not a validator), puts it
    /// after the validators (the first participant aggregates), and picks
    /// `key.threshold` validators of the key from `candidates`, in
    /// candidate order. [`Self::execute`] does not enforce the choice: it
    /// signs with the set the job names, so a caller that ignores this
    /// function can reuse a culprit. A confirmed culprit stays excluded for
    /// the family until an operator takes a different set by hand; silence
    /// is forgiven by the next attempt that does not repeat it, and an
    /// unchecked accusation never excludes anyone, so a wrong report cannot
    /// make the retry refuse while enough other validators remain.
    ///
    /// Refuses (`InvalidRequest`) when fewer than `key.threshold` validators
    /// remain, naming who was excluded. Not audited; never use with real
    /// funds.
    pub fn retry_participants(&self, family: &OperationFamilyId, key: &KeyDescriptor, candidates: &[ParticipantId]) -> OicResult<Vec<ParticipantId>> {
        let transitions = self.store.transitions(family);
        let errors = || transitions.iter().filter_map(|t| t.error.as_ref());
        let culprits: BTreeSet<&ParticipantId> = errors().filter(|e| e.culprits_confirmed).flat_map(|e| e.culprits.iter()).collect();
        // Accusations nobody checked (an aggregator's report) are not proof:
        // they only rank the accused behind the others.
        let accused: BTreeSet<&ParticipantId> = errors().filter(|e| !e.culprits_confirmed).flat_map(|e| e.culprits.iter()).collect();
        let latest_silent: BTreeSet<&ParticipantId> = transitions.last().and_then(|t| t.error.as_ref()).map(|e| e.unresponsive.iter().collect()).unwrap_or_default();
        let mut seen = BTreeSet::new();
        let (users, validators): (Vec<&ParticipantId>, Vec<&ParticipantId>) = candidates.iter().filter(|p| seen.insert(*p)).partition(|p| oic_crypto_provider::is_user_participant(p));
        let usable = |p: &&ParticipantId| key.participants.contains(p) && !culprits.contains(*p);
        let mut ranked: Vec<&ParticipantId> = validators.iter().copied().filter(usable).collect();
        ranked.sort_by_key(|p| latest_silent.contains(*p) || accused.contains(*p)); // stable: candidate order inside each group
        let needed = usize::from(key.threshold);
        if ranked.len() < needed {
            let excluded: Vec<&str> = culprits.iter().map(|p| p.as_str()).collect();
            return Err(OicError::invalid_request(format!("{} validators of key {} remain after excluding proven culprits [{}]; {needed} are needed", ranked.len(), key.key_id, excluded.join(", "))));
        }
        // Validators first: the first endpoint aggregates, and a user party
        // (a device-backed endpoint) cannot.
        let mut out: Vec<ParticipantId> = ranked.into_iter().take(needed).cloned().collect();
        out.extend(users.into_iter().cloned());
        Ok(out)
    }

    /// Record a refusal that happened before anything was reserved.
    fn refuse(&self, built: &BuiltCandidate, state: LifecycleState, error: OicError) -> OicError {
        let c = &built.candidate;
        let appended = self.store.append(Transition {
            operation_family_id: c.operation_family_id.clone(),
            candidate_id: c.candidate_id.clone(),
            candidate_revision: c.candidate_revision,
            state,
            at: self.clock.now(),
            session_id: None,
            reservation_id: None,
            envelope_body_hash: None,
            issuance_id: None,
            signed_tx_id: None,
            error: Some(error.clone()),
        });
        with_note(error, appended.err().map(|e| format!("lifecycle log append failed: {}", e.detail)))
    }

    /// Sign one job. See the crate docs for the steps and failure semantics.
    ///
    /// Returns the [`Issuance`] on success. Refuses before the authority is
    /// called with `ApprovalRequired`/`PolicyDenied` for a decision other than
    /// `Allow`, `StalePolicy` when `job.policy` is not the build policy, the
    /// [`AttestationGate`]'s error, `UnsupportedCapability` for an
    /// unconfigured adapter or mixed drivers, and `NotFound` for a participant
    /// without an endpoint (see
    /// `misconfigured_jobs_fail_before_anything_is_reserved`). After release
    /// any failure is `IssuanceUncertain`: do not retry the job; let the
    /// broadcaster resolve the family from chain evidence.
    pub fn execute(&self, job: SigningJob) -> OicResult<Issuance> {
        let built = &job.built;
        let c = &built.candidate;

        // 1. Decision gate: nothing reaches the authority without `Allow`.
        let rule_id = match &job.evaluation.decision {
            Decision::Allow { rule_id } => rule_id,
            Decision::RequireApprovals { required, satisfied, roles, .. } => {
                let e = OicError::new(ErrorCode::ApprovalRequired, format!("policy requires {required} approvals ({roles:?}); {satisfied} valid"));
                return Err(self.refuse(built, LifecycleState::AwaitingApproval, e));
            }
            Decision::Deny { reasons } => {
                return Err(self.refuse(built, LifecycleState::Rejected, OicError::policy_denied(format!("policy denied: {reasons:?}"))));
            }
        };

        // 2. Static preparation.
        let prepared = (|| {
            if policy_hash(&job.policy)? != policy_hash(&built.package.policy)? {
                return Err(OicError::new(ErrorCode::StalePolicy, "job policy differs from the policy the candidate was built under"));
            }
            let rule = job.policy.rules.iter().find(|r| &r.rule_id == rule_id).ok_or_else(|| OicError::policy_denied("decision names a rule not in the policy"))?;
            if job.evaluation.matched_rule.as_ref() != Some(rule) {
                return Err(OicError::invalid_request("evaluation's matched rule is not the rule its decision names"));
            }
            let adapter = self.adapters.get(&c.adapter_id).ok_or_else(|| OicError::unsupported(format!("no adapter {} configured", c.adapter_id)))?.clone();
            let key = &built.package.key;
            let driver = driver_for(key)?;
            driver.check_participants(key, &job.participant_set)?;
            let endpoints = job
                .participant_set
                .iter()
                .map(|p| self.signers.get(p).cloned().or_else(|| self.users.as_ref().and_then(|u| u.user_endpoint(p))).map(|e| (p.clone(), e)).ok_or_else(|| OicError::new(ErrorCode::NotFound, format!("no signer endpoint for participant {p}"))))
                .collect::<OicResult<Vec<_>>>()?;
            // A user key's user party is always local to the coordinator;
            // only the validators may exchange rounds over the network.
            let user = user_key_network(key).map(|_| UserKeyId::parse(&key.key_id).map(|u| user_participant_id(&u.root_id))).transpose()?;
            let validators = || endpoints.iter().filter(|(p, _)| Some(p) != user.as_ref());
            if validators().any(|(_, e)| e.exchanges_peer_messages()) && validators().any(|(_, e)| !e.exchanges_peer_messages()) {
                return Err(OicError::unsupported("mixed local and peer-network protocol drivers"));
            }
            if endpoints.iter().any(|(p, e)| Some(p) == user.as_ref() && e.exchanges_peer_messages()) {
                return Err(OicError::unsupported("the user party must be a local endpoint"));
            }
            let session_id = SigningSessionId::new(format!("sess-{}", uuid::Uuid::new_v4())).ok_or_else(|| OicError::internal("session id"))?;
            let body = envelope_body(built, adapter.as_ref(), &job.profile, job.grants.clone(), session_id, job.participant_set.clone(), job.issuance_deadline)?;
            let payloads: Vec<NativeSigningPayload> = body.native_signing_payloads.iter().filter(|p| p.required_key_id == key.key_id && p.scheme_id == key.scheme).cloned().collect();
            if payloads.is_empty() {
                return Err(OicError::unsupported("the candidate carries no signing payload for the key"));
            }
            if payloads.len() > 1 && user.is_some() {
                return Err(OicError::unsupported("several signing payloads per envelope run only with a non-user key; a super wallet user key co-signs exactly one payload per operation"));
            }
            // Every payload session of the envelope is live at once; a
            // cggmp24 provider aborts its oldest running session beyond
            // MAX_LIVE_SESSIONS, so a larger spend could never finish.
            if key.backend_id == oic_crypto_provider_cggmp24_secp256k1::BACKEND_ID && payloads.len() > oic_crypto_provider_cggmp24_secp256k1::MAX_LIVE_SESSIONS {
                return Err(OicError::unsupported(format!(
                    "{} signing payloads exceed the {} live cggmp24 sessions a signer runs at once; split the spend",
                    payloads.len(),
                    oic_crypto_provider_cggmp24_secp256k1::MAX_LIVE_SESSIONS
                )));
            }
            Ok((rule.clone(), adapter, driver, endpoints, body, payloads))
        })();
        let (rule, adapter, driver, endpoints, body, payloads) = prepared.map_err(|e| self.refuse(built, LifecycleState::Rejected, e))?;
        if let Some(gate) = &self.attestation {
            gate.require(&body, &signing_materials(&built.package)).map_err(|e| self.refuse(built, LifecycleState::Rejected, e))?;
        }
        let jr = JobRecord {
            family: c.operation_family_id.clone(),
            candidate_id: c.candidate_id.clone(),
            candidate_revision: c.candidate_revision,
            session_id: body.signer_session_id.clone(),
            reservation_id: body.budget_reservation_id.clone(),
            envelope_body_hash: envelope_body_hash(&body)?,
        };

        // 3. Reserve.
        let reserved = self
            .authority
            .reserve(ReserveRequest {
                family_id: body.operation_family_id.clone(),
                candidate_id: body.candidate_id.clone(),
                candidate_revision: body.candidate_revision,
                vault_id: body.vault_id.clone(),
                intent_id: body.intent_id.clone(),
                policy_epoch: body.policy_epoch,
                policy_hash: body.policy_hash,
                claims: built.verified.claims.clone(),
                grants: body.approval_grants.clone(),
                envelope_body_hash: jr.envelope_body_hash,
                signer_session_id: jr.session_id.clone(),
                issuance_deadline: body.issuance_deadline,
                policy_decision: Decision::Allow { rule_id: rule.rule_id.clone() },
                exposure_limits: exposure_limits(&rule, &built.verified.claims),
            })
            .map(|(_, receipt)| receipt)
            .map_err(|e| self.refuse(built, LifecycleState::Rejected, e))?;
        let envelope = AuthorizationEnvelope { body, authorization_state_receipt: reserved };
        let mut opened: Vec<Arc<dyn SignerEndpoint>> = Vec::new();
        if let Err(e) = self.record(&jr, LifecycleState::Reserved, None, None, None) {
            return Err(self.abort_before_issuance(&jr, &opened, e));
        }

        // 4. Sessions, round 1, share-round delivery (buffered by signers).
        let materials = signing_materials(&built.package);
        let pre = self.pre_release(&envelope, &materials, &payloads, built, driver.as_ref(), &endpoints, &mut opened);
        let (runs, co_sign) = match pre.and_then(|t| self.record(&jr, LifecycleState::Authorized, None, None, None).map(|_| t)) {
            Ok(t) => t,
            Err(e) => return Err(self.abort_before_issuance(&jr, &opened, e)),
        };

        // 5. Release: the point of possible issuance.
        let released = self.authority.release(ReleaseRequest {
            reservation_id: jr.reservation_id.clone(),
            reservation_version: envelope.body.reservation_version,
            envelope_body_hash: jr.envelope_body_hash,
            signer_session_id: jr.session_id.clone(),
            expected_policy_epoch: envelope.body.policy_epoch,
            freshness: FreshnessContext { now: self.clock.now() },
        });
        let (release_receipt, issuance_record) = match released {
            Ok(r) => r,
            Err(e) if e.code == ErrorCode::IssuanceUncertain => {
                // An RPC timeout can hide a committed release. Neither retry
                // nor abort can establish that issuance did not happen.
                let err = uncertain(&jr.reservation_id, &jr.session_id, &e);
                let recorded = self.record(&jr, LifecycleState::IssuanceUnknown, None, None, Some(e));
                return Err(with_note(err, recorded.err().map(|e| format!("lifecycle log append failed: {}", e.detail))));
            }
            Err(e) => return Err(self.abort_before_issuance(&jr, &opened, e)),
        };

        // 6. Shares, aggregation, native assembly. Never abort from here on.
        let post = self
            .record(&jr, LifecycleState::IssuanceCommitted, Some(issuance_record.issuance_id.clone()), None, None)
            .and_then(|_| {
                let ctx = Attribution { driver: driver.as_ref(), materials: &materials };
                self.post_release(&envelope, &release_receipt, built, adapter.as_ref(), &endpoints, &runs, &ctx)
            })
            .and_then(|signed| {
                // Order the observation at the authority before reporting it
                // locally. A failure here is IssuanceUnknown: the signature
                // exists, and the signers return the same one on a retry.
                self.authority.record_signature(
                    &jr.reservation_id,
                    SignatureObservation {
                        envelope_body_hash: jr.envelope_body_hash,
                        signer_session_id: jr.session_id.clone(),
                        signed_tx_id: signed.signed.chain_tx_id.clone(),
                        signed_transaction_hash: oic_canonical_encoding::sha256(signed.signed.signed_bytes.as_slice()),
                    },
                )?;
                self.record(&jr, LifecycleState::SignatureObserved, Some(issuance_record.issuance_id.clone()), Some(signed.signed.chain_tx_id.clone()), None)?;
                Ok(signed)
            });
        match post {
            Ok(signed) => Ok(Issuance { envelope, release_receipt, issuance_record, signed, co_sign }),
            Err(e) => {
                let err = uncertain(&jr.reservation_id, &jr.session_id, &e);
                let appended = self.record(&jr, LifecycleState::IssuanceUnknown, Some(issuance_record.issuance_id.clone()), None, Some(e));
                Err(with_note(err, appended.err().map(|a| format!("lifecycle log append failed: {}", a.detail))))
            }
        }
    }

    /// Open every session, relay round 1, and deliver the share-round
    /// messages. Every endpoint whose session opened is pushed to `opened`.
    /// Returns one [`PayloadRun`] per backend session and, for a user key,
    /// the co-sign record of the session.
    #[allow(clippy::too_many_arguments)]
    fn pre_release(
        &self,
        envelope: &AuthorizationEnvelope,
        materials: &oic_signer::SigningMaterials,
        payloads: &[NativeSigningPayload],
        built: &BuiltCandidate,
        driver: &dyn BackendDriver,
        endpoints: &[(ParticipantId, Arc<dyn SignerEndpoint>)],
        opened: &mut Vec<Arc<dyn SignerEndpoint>>,
    ) -> OicResult<(Vec<PayloadRun>, Option<UserCoSign>)> {
        let session_id = &envelope.body.signer_session_id;
        let generations: BTreeMap<ParticipantId, Epoch> = endpoints.iter().map(|(p, e)| (p.clone(), e.generation())).collect();
        let payload = match payloads {
            [one] => one,
            several => return self.pre_release_payloads(envelope, materials, several, driver, endpoints, &generations, opened).map(|runs| (runs, None)),
        };
        let run = |transcript| vec![PayloadRun { session_id: session_id.clone(), payload: payload.clone(), transcript }];
        let ctx = SessionContext { session_id, key: &materials.key, payload, participants: &envelope.body.participant_set, generations: &generations };
        let now = self.clock.now();
        // The deadline every signer enforces and the authority's receipt binds.
        let deadline = envelope.body.issuance_deadline;
        let user = oic_signer::user_party(&envelope.body, &materials.key, &built.verified)?;
        let networked = endpoints.iter().any(|(_, e)| e.exchanges_peer_messages());
        if let (Some((_, party)), true, oic_crypto_provider_cggmp24_secp256k1::BACKEND_ID) = (&user, networked, materials.key.backend_id.as_str()) {
            return self.pre_release_relayed_user(envelope, materials, party, endpoints, opened).map(|()| (run(Vec::new()), None));
        }
        if let (Some((network, party)), true) = (&user, networked) {
            return self.pre_release_networked_user(envelope, materials, network, party, driver, &ctx, endpoints, opened).map(|c| (run(Vec::new()), Some(c)));
        }
        let mut round1 = Round1::new();
        for (p, ep) in endpoints {
            // A session that opened is aborted even when its answer was late.
            let mut did_open = false;
            let step = self.timed(Some(deadline), p, true, || {
                let step = ep.open_session(envelope, materials, now);
                did_open = step.is_ok();
                step
            });
            if did_open {
                opened.push(ep.clone());
            }
            let step = step?;
            let msgs = match step {
                ProtocolStep::Send(msgs) => msgs,
                ProtocolStep::Waiting => Vec::new(),
                other => return Err(OicError::internal(format!("{p} answered open_session with {other:?}"))),
            };
            round1.insert(p.clone(), msgs);
        }
        if networked {
            if round1.values().any(|messages| !messages.is_empty()) {
                return Err(OicError::internal("network endpoint exposed an MPC round"));
            }
            // A core that waits for a silent peer fails its own preparation
            // too, so only an unreachable core is named here.
            for (p, ep) in endpoints {
                self.timed(None, p, false, || ep.await_prepared(session_id))?;
            }
            return Ok((run(Vec::new()), None));
        }
        let round2 = driver.round2(&ctx, &round1)?;
        // The co-sign record reads FROST round-1 commitments; a cggmp24
        // user session has none (its round messages are identity-signed).
        let co_sign = match &user {
            Some((network, party)) if materials.key.backend_id != oic_crypto_provider_cggmp24_secp256k1::BACKEND_ID => {
                Some(co_sign(session_id, network, party, payload, &materials.key.backend_id, &round1, &round2)?)
            }
            _ => None,
        };
        let queue: VecDeque<Delivery> = driver.relay_round1(&ctx, &round1)?.into_iter().chain(round2).collect();
        Ok((run(self.deliver(deadline, driver, &ctx, endpoints, queue)?), co_sign))
    }

    /// Deliver `queue` and every reply the driver routes, until nothing is
    /// left; returns the messages delivered. Each delivery is timed against
    /// the session's signed `deadline` ([`Self::timed`]).
    fn deliver(
        &self,
        deadline: UnixSeconds,
        driver: &dyn BackendDriver,
        ctx: &SessionContext<'_>,
        endpoints: &[(ParticipantId, Arc<dyn SignerEndpoint>)],
        mut queue: VecDeque<Delivery>,
    ) -> OicResult<Vec<oic_crypto_provider::PeerMessage>> {
        let mut delivered = 0usize;
        let mut transcript = Vec::new();
        while let Some(d) = queue.pop_front() {
            delivered += 1;
            if delivered > MAX_PRE_RELEASE_DELIVERIES {
                return Err(OicError::internal(format!("more than {MAX_PRE_RELEASE_DELIVERIES} pre-release deliveries in one session")));
            }
            let ep = endpoints.iter().find(|(p, _)| *p == d.to).map(|(_, e)| e).ok_or_else(|| OicError::internal(format!("driver addressed non-participant {}", d.to)))?;
            match self.timed(Some(deadline), &d.to, true, || ep.receive(ctx.session_id, &d.message))? {
                ProtocolStep::Waiting => {}
                ProtocolStep::Send(messages) => queue.extend(driver.relay_reply(ctx, &d.to, messages)?),
                other => return Err(OicError::internal(format!("{} answered a pre-release message with {other:?}", d.to))),
            }
            transcript.push(d.message);
        }
        Ok(transcript)
    }

    /// Several payloads for the key (RFC 0001 §3.3, a multi-input Bitcoin
    /// spend): every local validator verifies the envelope once and opens
    /// one payload session per payload
    /// ([`SignerEndpoint::open_payload_sessions`]); each payload session
    /// then runs its rounds like a single-payload session: through the
    /// coordinator for local endpoints, among the cores themselves for
    /// networked ones, which the coordinator then waits on per payload
    /// session. Only non-user keys reach here (checked before reservation).
    #[allow(clippy::too_many_arguments)]
    fn pre_release_payloads(
        &self,
        envelope: &AuthorizationEnvelope,
        materials: &oic_signer::SigningMaterials,
        payloads: &[NativeSigningPayload],
        driver: &dyn BackendDriver,
        endpoints: &[(ParticipantId, Arc<dyn SignerEndpoint>)],
        generations: &BTreeMap<ParticipantId, Epoch>,
        opened: &mut Vec<Arc<dyn SignerEndpoint>>,
    ) -> OicResult<Vec<PayloadRun>> {
        let ids = payloads
            .iter()
            .map(|p| oic_signer::payload_session_id(&envelope.body.signer_session_id, p.payload_index, payloads.len()))
            .collect::<OicResult<Vec<_>>>()?;
        let now = self.clock.now();
        let deadline = envelope.body.issuance_deadline;
        let networked = endpoints.iter().any(|(_, e)| e.exchanges_peer_messages());
        let mut round1: Vec<Round1> = vec![Round1::new(); payloads.len()];
        for (p, ep) in endpoints {
            // Sessions that opened are aborted even when the answer was late.
            let mut did_open = false;
            let steps = self.timed(Some(deadline), p, true, || {
                let steps = ep.open_payload_sessions(envelope, materials, now);
                did_open = steps.is_ok();
                steps
            });
            if did_open {
                opened.push(ep.clone());
            }
            let steps = steps?;
            if steps.iter().map(|(id, _)| id).ne(ids.iter()) {
                return Err(OicError::internal(format!("{p} opened payload sessions other than the envelope's")));
            }
            for (slot, (_, step)) in round1.iter_mut().zip(steps) {
                let msgs = match step {
                    ProtocolStep::Send(msgs) => msgs,
                    ProtocolStep::Waiting => Vec::new(),
                    other => return Err(OicError::internal(format!("{p} answered open_payload_sessions with {other:?}"))),
                };
                slot.insert(p.clone(), msgs);
            }
        }
        if networked {
            // The cores run every payload session's rounds among themselves;
            // each must have buffered every payload's share round before
            // release. As for one payload, only an unreachable core is named.
            if round1.iter().flat_map(|r| r.values()).any(|messages| !messages.is_empty()) {
                return Err(OicError::internal("network endpoint exposed an MPC round"));
            }
            for (p, ep) in endpoints {
                for session_id in &ids {
                    self.timed(None, p, false, || ep.await_prepared(session_id))?;
                }
            }
            return Ok(ids.into_iter().zip(payloads).map(|(session_id, payload)| PayloadRun { session_id, payload: payload.clone(), transcript: Vec::new() }).collect());
        }
        let mut runs = Vec::with_capacity(payloads.len());
        for ((session_id, payload), round1) in ids.into_iter().zip(payloads).zip(round1) {
            let ctx = SessionContext { session_id: &session_id, key: &materials.key, payload, participants: &envelope.body.participant_set, generations };
            let round2 = driver.round2(&ctx, &round1)?;
            let queue: VecDeque<Delivery> = driver.relay_round1(&ctx, &round1)?.into_iter().chain(round2).collect();
            let transcript = self.deliver(deadline, driver, &ctx, endpoints, queue)?;
            runs.push(PayloadRun { session_id, payload: payload.clone(), transcript });
        }
        Ok(runs)
    }

    /// A user session whose validators are networked cores: the user (a
    /// local endpoint) opens first; each core opens with the user's public
    /// round-1 message and returns its own, which go to the user; once
    /// every core has its signing package, the user gets the same package.
    #[allow(clippy::too_many_arguments)]
    fn pre_release_networked_user(
        &self,
        envelope: &AuthorizationEnvelope,
        materials: &oic_signer::SigningMaterials,
        network: &KeyId,
        party: &oic_crypto_provider::UserParty,
        driver: &dyn BackendDriver,
        ctx: &SessionContext<'_>,
        endpoints: &[(ParticipantId, Arc<dyn SignerEndpoint>)],
        opened: &mut Vec<Arc<dyn SignerEndpoint>>,
    ) -> OicResult<UserCoSign> {
        let session_id = ctx.session_id;
        let now = self.clock.now();
        let deadline = envelope.body.issuance_deadline;
        let (_, user) = endpoints.iter().find(|(p, _)| *p == party.participant).ok_or_else(|| OicError::internal("no endpoint for the user party"))?;
        let user_round1 = match user.open_session(envelope, materials, now)? {
            ProtocolStep::Send(messages) => match <[_; 1]>::try_from(messages) {
                Ok([m]) => m,
                Err(_) => return Err(OicError::internal("the user party must emit exactly one round-1 message")),
            },
            other => return Err(OicError::internal(format!("the user party answered open_session with {other:?}"))),
        };
        opened.push(user.clone());
        let mut round1 = Round1::from([(party.participant.clone(), vec![user_round1.clone()])]);
        for (p, ep) in endpoints.iter().filter(|(p, _)| *p != party.participant) {
            let message = self.timed(Some(deadline), p, false, || ep.open_user_session(envelope, materials, now, &user_round1))?;
            opened.push(ep.clone());
            let protocol = match materials.key.backend_id.as_str() {
                oic_crypto_provider_frost_secp256k1_tr::suite::BACKEND_ID => oic_crypto_provider_frost_secp256k1_tr::user_share::USER_PROTOCOL_VERSION,
                _ => USER_PROTOCOL_VERSION,
            };
            if message.from != *p || message.key_id != *network || message.protocol_version != protocol {
                return Err(OicError::internal(format!("{p} returned a round-1 message that is not its own user-session commitment")));
            }
            round1.insert(p.clone(), vec![message]);
        }
        let round2 = driver.round2(ctx, &round1)?;
        for (p, messages) in round1.iter().filter(|(p, _)| **p != party.participant) {
            for m in messages {
                if user.receive(session_id, m)? != ProtocolStep::Waiting {
                    return Err(OicError::internal(format!("the user party answered {p}'s round-1 message with output")));
                }
            }
        }
        for (p, ep) in endpoints.iter().filter(|(p, _)| *p != party.participant) {
            self.timed(None, p, false, || ep.await_prepared(session_id))?;
        }
        for d in round2.iter().filter(|d| d.to == party.participant) {
            if user.receive(session_id, &d.message)? != ProtocolStep::Waiting {
                return Err(OicError::internal("the user party answered the signing package before release"));
            }
        }
        co_sign(session_id, network, party, ctx.payload, &materials.key.backend_id, &round1, &round2)
    }

    /// A cggmp24 user session whose validators are networked cores: the
    /// user (a local endpoint) opens first; each core opens with the user's
    /// messages for it and answers with its own messages for the user. The
    /// cores exchange their rounds with each other themselves; the
    /// coordinator keeps relaying between the user and each core until every
    /// core reports prepared with nothing left for the user, polling while
    /// nothing moves, for at most [`RELAYED_USER_PREPARE_TIMEOUT`].
    fn pre_release_relayed_user(
        &self,
        envelope: &AuthorizationEnvelope,
        materials: &oic_signer::SigningMaterials,
        party: &oic_crypto_provider::UserParty,
        endpoints: &[(ParticipantId, Arc<dyn SignerEndpoint>)],
        opened: &mut Vec<Arc<dyn SignerEndpoint>>,
    ) -> OicResult<()> {
        use oic_crypto_provider_cggmp24_secp256k1::user_share::USER_PROTOCOL_VERSION as CGGMP24_USER;
        let session_id = &envelope.body.signer_session_id;
        let key = &materials.key;
        let network = user_key_network(key).ok_or_else(|| OicError::internal("not a user key"))?;
        let now = self.clock.now();
        let deadline = envelope.body.issuance_deadline;
        let (_, user) = endpoints.iter().find(|(p, _)| *p == party.participant).ok_or_else(|| OicError::internal("no endpoint for the user party"))?;
        let cores: Vec<&(ParticipantId, Arc<dyn SignerEndpoint>)> = endpoints.iter().filter(|(p, _)| *p != party.participant).collect();
        // The user's messages for each core, in emission order.
        let mut to_core: BTreeMap<ParticipantId, Vec<oic_crypto_provider::PeerMessage>> = cores.iter().map(|(p, _)| (p.clone(), Vec::new())).collect();
        let route = |to_core: &mut BTreeMap<ParticipantId, Vec<oic_crypto_provider::PeerMessage>>, messages: Vec<oic_crypto_provider::PeerMessage>| -> OicResult<()> {
            for m in messages {
                if m.from != party.participant || m.session_id != *session_id || m.protocol_version != CGGMP24_USER {
                    return Err(OicError::internal("the user party emitted a message that is not its own for this session"));
                }
                match &m.to {
                    Some(to) => to_core.get_mut(to).ok_or_else(|| OicError::internal(format!("the user party addressed non-core {to}")))?.push(m),
                    None => to_core.values_mut().for_each(|queue| queue.push(m.clone())),
                }
            }
            Ok(())
        };
        match user.open_session(envelope, materials, now)? {
            ProtocolStep::Send(messages) => route(&mut to_core, messages)?,
            other => return Err(OicError::internal(format!("the user party answered open_session with {other:?}"))),
        }
        opened.push(user.clone());
        let mut prepared: BTreeMap<ParticipantId, bool> = BTreeMap::new();
        let mut from_cores = Vec::new();
        for (p, ep) in &cores {
            let first = std::mem::take(to_core.get_mut(p).expect("queue per core"));
            let (messages, ready) = self.timed(Some(deadline), p, false, || ep.open_user_relay(envelope, materials, now, &first))?;
            opened.push(ep.clone());
            prepared.insert(p.clone(), ready);
            from_cores.push((p.clone(), messages));
        }
        let started = std::time::Instant::now();
        loop {
            let moved = from_cores.iter().any(|(_, m)| !m.is_empty()) || to_core.values().any(|q| !q.is_empty());
            for (p, messages) in std::mem::take(&mut from_cores) {
                for m in messages {
                    if m.from != p || m.session_id != *session_id || m.key_id != network || m.protocol_version != CGGMP24_USER || m.to.as_ref().is_some_and(|to| *to != party.participant) {
                        return Err(OicError::internal(format!("{p} relayed a message that is not its own for the user")));
                    }
                    match user.receive(session_id, &m)? {
                        ProtocolStep::Waiting => {}
                        ProtocolStep::Send(out) => route(&mut to_core, out)?,
                        other => return Err(OicError::internal(format!("the user party answered {p}'s message with {other:?} before release"))),
                    }
                }
            }
            if prepared.values().all(|ready| *ready) && to_core.values().all(|q| q.is_empty()) {
                return Ok(());
            }
            if started.elapsed() > RELAYED_USER_PREPARE_TIMEOUT {
                return Err(OicError::new(ErrorCode::SessionRejected, "relayed user session did not prepare in time"));
            }
            if !moved {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            for (p, ep) in &cores {
                let batch = std::mem::take(to_core.get_mut(p).expect("queue per core"));
                let (messages, ready) = self.timed(Some(deadline), p, false, || ep.user_relay(session_id, key, &batch))?;
                prepared.insert(p.clone(), ready);
                from_cores.push((p.clone(), messages));
            }
        }
    }

    /// Deliver the authority's release receipt to every payload session,
    /// collect one output per participant and session, aggregate each
    /// session, assemble the signatures in payload order, and verify
    /// natively.
    #[allow(clippy::too_many_arguments)]
    fn post_release(
        &self,
        envelope: &AuthorizationEnvelope,
        release_receipt: &AuthorityReceipt,
        built: &BuiltCandidate,
        adapter: &dyn ChainAdapter,
        endpoints: &[(ParticipantId, Arc<dyn SignerEndpoint>)],
        runs: &[PayloadRun],
        attribution: &Attribution<'_>,
    ) -> OicResult<VerifiedSignedTransaction> {
        let now = self.clock.now();
        let deadline = envelope.body.issuance_deadline;
        let mut signatures = Vec::with_capacity(runs.len());
        for run in runs {
            let session_id = &run.session_id;
            let mut shares = Vec::with_capacity(endpoints.len());
            for (p, ep) in endpoints {
                // After release a late share is still a share: only a call that
                // failed unreachable, or failed across the signed deadline, is named.
                let steps = self.timed(Some(deadline), p, false, || ep.release(session_id, release_receipt, now))?;
                let outputs: Vec<ProtocolStep> = steps.into_iter().filter(|s| *s != ProtocolStep::Waiting).collect();
                let share = match outputs.as_slice() {
                    [ProtocolStep::Share(b)] => b.clone(),
                    [ProtocolStep::Complete(sig)] => sig.bytes.clone(),
                    other => return Err(OicError::internal(format!("{p} produced {other:?} on release of {session_id} instead of one share"))),
                };
                shares.push((p.clone(), share));
            }
            let (aggregator_id, aggregator) = endpoints.first().ok_or_else(|| OicError::internal("empty participant set"))?;
            match self.timed(Some(deadline), aggregator_id, false, || aggregator.aggregate(session_id, &shares)) {
                Ok(sig) => signatures.push(sig),
                // A signer whose own journal failed answers RecoveryRequired but keeps
                // the culprits it found; the cleanup below must still run.
                Err(e) if e.code == ErrorCode::MisbehavingParticipant || !e.culprits.is_empty() => {
                    return Err(self.identifiable_abort(envelope, endpoints, aggregator_id, &shares, run, attribution, e));
                }
                Err(e) => return Err(e),
            }
        }
        let key = &built.package.key;
        let signed = adapter.assemble_signed_transaction(&built.candidate, key, &signatures)?;
        adapter.verify_signed_transaction(&signed, &built.candidate, key)
    }

    /// Post-release identifiable abort: the aggregator reported culprits.
    ///
    /// Every participant's session is aborted, so none of them takes part in
    /// this session again. The reservation is NOT aborted: release already
    /// happened, and a participant could still combine valid shares
    /// elsewhere, so the exposure stays outstanding (§5.4) and the caller
    /// records `ISSUANCE_UNKNOWN` with the returned error, whose `culprits`
    /// the lifecycle log keeps. When identities are configured and the
    /// driver can attribute, the culprits are the coordinator's own
    /// recomputation from the signed transcript; if that finds no bad share
    /// while the aggregator blamed someone, the aggregator itself is named.
    #[allow(clippy::too_many_arguments)]
    fn identifiable_abort(
        &self,
        envelope: &AuthorizationEnvelope,
        endpoints: &[(ParticipantId, Arc<dyn SignerEndpoint>)],
        aggregator: &ParticipantId,
        shares: &[(ParticipantId, Bytes)],
        run: &PayloadRun,
        a: &Attribution<'_>,
        reported: OicError,
    ) -> OicError {
        let mut notes = Vec::new();
        for (p, ep) in endpoints {
            if let Err(e) = ep.abort(&envelope.body.signer_session_id) {
                notes.push(format!("abort at {p} failed: {}", e.detail));
            }
        }
        let generations: BTreeMap<ParticipantId, Epoch> = endpoints.iter().map(|(p, e)| (p.clone(), e.generation())).collect();
        let ctx = SessionContext {
            session_id: &run.session_id,
            key: &a.materials.key,
            payload: &run.payload,
            participants: &envelope.body.participant_set,
            generations: &generations,
        };
        let checked = if self.identities.is_empty() {
            Err(OicError::unsupported("no participant identities configured"))
        } else {
            a.driver.attribute(&ctx, &run.transcript, shares, &self.identities, self.frost_public_packages.get(&(a.materials.key.key_id.clone(), a.materials.key.key_epoch)))
        };
        let names = |c: &[ParticipantId]| c.iter().map(|p| p.as_str()).collect::<Vec<_>>().join(", ");
        let mut confirmed = false;
        let (culprits, how) = match checked {
            Ok(found) if !found.is_empty() => {
                confirmed = true;
                let how = format!("the coordinator confirmed {} from the signed transcript", names(&found));
                (found, how)
            }
            Ok(_) => {
                confirmed = true;
                (
                    vec![aggregator.clone()],
                    format!("aggregator {aggregator} blamed {} but every signed share is consistent; the aggregator is named instead", names(&reported.culprits)),
                )
            }
            // Only when attribution is unavailable is the aggregator's
            // report kept, labelled unchecked. Any other failure means the
            // evidence the aggregator relayed did not verify, so its
            // accusation is not trusted and the aggregator is named.
            Err(e) if e.code == ErrorCode::UnsupportedCapability => {
                (reported.culprits.clone(), format!("reported by aggregator {aggregator}, not independently checked ({})", e.detail))
            }
            Err(e) => (
                vec![aggregator.clone()],
                format!("aggregator {aggregator} blamed {} but its evidence failed verification ({}); the aggregator is named instead", names(&reported.culprits), e.detail),
            ),
        };
        if !notes.is_empty() {
            notes.insert(0, how);
        } else {
            notes.push(how);
        }
        if reported.code != ErrorCode::MisbehavingParticipant {
            notes.push(format!("the aggregator answered {:?} with its findings", reported.code));
        }
        let e = OicError::misbehaving(culprits, format!("{}; {}", reported.detail, notes.join("; ")));
        if confirmed {
            e.with_confirmed_culprits()
        } else {
            e
        }
    }

    /// Pre-issuance failure: abort opened sessions and the reservation.
    fn abort_before_issuance(&self, job: &JobRecord, opened: &[Arc<dyn SignerEndpoint>], cause: OicError) -> OicError {
        // Without a release receipt no signer can produce output; aborting
        // additionally burns their one-time state. A failing abort is noted.
        let mut notes: Vec<String> = Vec::new();
        for ep in opened {
            if let Err(e) = ep.abort(&job.session_id) {
                notes.push(format!("abort at {} failed: {}", ep.participant_id(), e.detail));
            }
        }
        let (state, err) = match self.authority.abort_before_issuance(&job.reservation_id) {
            Ok(_) => (LifecycleState::AbortedBeforeIssuance, cause.clone()),
            Err(e) if e.code == ErrorCode::IssuanceUncertain => (LifecycleState::IssuanceUnknown, uncertain(&job.reservation_id, &job.session_id, &cause)),
            Err(e) => {
                // The reservation is still held (exposure retained) until it
                // expires; the lifecycle stays pre-issuance.
                notes.push(format!("reservation abort failed: {:?}: {}", e.code, e.detail));
                (LifecycleState::Reserved, cause.clone())
            }
        };
        if let Err(e) = self.record(job, state, None, None, Some(cause)) {
            notes.push(format!("lifecycle log append failed: {}", e.detail));
        }
        with_note(err, if notes.is_empty() { None } else { Some(notes.join("; ")) })
    }
}
