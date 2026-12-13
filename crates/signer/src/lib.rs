//! # oic-signer
//!
//! The signer boundary of RFC 0001 §1.1: the only component that holds a key
//! share. It trusts nothing the coordinator says about an operation. Before
//! contributing anything it re-verifies the whole authorization from the
//! objects themselves (I1–I3), and it withholds every share-producing
//! protocol step until the authorization-state authority's *release* receipt
//! for that exact envelope and session is presented (§5.4 steps 5–6).
//!
//! ## How to use it
//!
//! 1. Configure a [`SignerIdentity`] and [`TrustRoots`] out of band, pick
//!    the pinned adapters and one `CryptoProvider` backend, and call
//!    [`Signer::open`] with a one-time-state ledger and a
//!    [`GenerationStore`].
//! 2. [`Signer::load_key`] each sealed share this participant holds.
//! 3. Per operation: [`Signer::open_session`] (runs every check below),
//!    [`Signer::receive`] each peer message, [`Signer::release`] with the
//!    authority's `Release` receipt, and [`Signer::aggregate`] on one
//!    participant. With a replicated authority use the `*_finalized`
//!    methods instead (see [`FinalizedAuthorityConfig`]).
//! 4. To check envelopes without a share, for example to attest them, use
//!    [`PolicyVerifier`].
//!
//! `tests/evm.rs`, `tests/solana.rs`, `tests/xrpl.rs` and
//! `tests/evm_threshold.rs` run the whole sequence with the dev, FROST and
//! cggmp24 backends, and each A-numbered test shows one refusal;
//! `tests/generation.rs` covers generations and rollback.
//!
//! ## Verification ([`Signer::verify_envelope`])
//!
//! In order, failing closed with stable [`ErrorCode`]s:
//!
//! 1. **Scope** (I2, I8): institution/environment, key id/epoch (the key must
//!    be loaded and equal to the loaded descriptor), `public_key_hash`,
//!    wallet/vault/intent/candidate/chain-profile ids, vault policy id,
//!    participant set (contains this signer, members of the key, ≥ threshold).
//! 2. **Chain profile**: an enrolled profile with the envelope's id and
//!    canonical hash; evidence scope and freshness; evidence hash.
//! 3. **Adapter**: pinned adapter version and verifier build hash, the build
//!    hash accepted by the trust roots; candidate bytes equal envelope bytes.
//! 4. **Policy** (I6): administrative quorum signatures, policy id/epoch/hash,
//!    allowlist version, intent hash.
//! 5. **Grants**: every grant signature, role, and expiry
//!    ([`oic_approval_verifier::verify_grants`]) and binding to this intent,
//!    vault, policy epoch, institution, environment.
//! 6. **Native re-derivation** (I1): the signer's own pinned adapter
//!    re-decodes `native_unsigned_bytes` against the intent (or the bounded
//!    template, §3.4), re-derives the signing payloads, and the decoded
//!    operation hash, payloads, resources, outflow and fee maxima, and every
//!    exact-candidate preview hash must match the envelope.
//! 7. **Policy kernel**: [`oic_policy_kernel::evaluate`] must return `Allow`.
//!    The signer cannot see global exposure (RFC §5.1: a quorum of signers
//!    alone cannot establish a globally consistent spending counter), so I4
//!    (reserved exposure) is enforced by the authority and proven by its
//!    receipt (step 8). The kernel run here enforces every *local* rule: hard
//!    denials, allowlists, per-operation amount and fee limits, approvals,
//!    operating windows, and freshness. Rolling limits are evaluated with zero
//!    prior exposure (see `local_exposure_view`), i.e. this single operation
//!    must fit each window on its own; an empty [`oic_policy_kernel::ExposureView`]
//!    would make every rolling-limit rule deny for lack of data.
//! 8. **Authority receipt**: reservation id derivation, the *Reserved*
//!    receipt's signature by the enrolled authority key, binding to
//!    `envelope_body_hash`, session, candidate, reservation, policy epoch,
//!    institution/environment, validity window (skew applies to `issued_at`
//!    only), and the issuance deadline.
//! 9. **Payload selection**: every payload for this key under the backend's
//!    scheme, with distinct payload indexes. [`Signer::open_session`] takes
//!    exactly one; [`Signer::open_payload_sessions`] opens one backend
//!    session per payload (RFC 0001 §3.3, multi-input Bitcoin), each under
//!    [`payload_session_id`] and released by the envelope's one receipt.
//!
//! ## Session and message gating
//!
//! * A session id is opened at most once per signer instance, ever (A11):
//!   a retry needs a new envelope, session id, and one-time record.
//! * [`Signer::receive`] checks the message's session, key id/epoch, that the
//!   sender is in the session's participant set, that it is addressed to
//!   this signer (or broadcast), and that `from_generation` is not below the
//!   sender's known generation ([`Signer::set_peer_generation`]; for messages
//!   attributed to this signer, exactly this instance's generation).
//!   Messages with `round < share_producing_round` advance the backend
//!   immediately; later rounds are buffered (bounded) until release.
//! * [`Signer::release`] verifies the *Release* receipt, marks the session
//!   released, and feeds the buffered messages in arrival order.
//! * Any `Share`/`Complete` step is handed out only if the session is
//!   released *and* the session's one-time-state record is durably consumed
//!   and bound to `SHA-256(message_or_digest)` in the ledger; otherwise the
//!   session is aborted and `Internal` is returned.
//! * An aborted session's one-time record is burned (consumed against a
//!   sentinel hash) when the ledger allows it, so the backend can never use
//!   it afterwards.
//!
//! * Coordinator-originated messages (dev release message, FROST round-2
//!   `SigningPackage`) must be attributed to a session participant: the dev
//!   backend's message to this signer itself (with this instance's
//!   generation), FROST packages to another signing participant (the FROST
//!   backend refuses `from == self`). Their content is verified by the
//!   backend, so attribution carries no authority.
//!
//! ## Super wallet user keys (not audited; never use with real funds)
//!
//! A user key (`sw-user-key/<scheme>/<root>`, descriptor built by
//! `oic_crypto_provider::user_key_descriptor`) is co-signed by the user
//! party `sw-user:<root>` and at least `t` validators of the network key it
//! names. Load it with [`Signer::load_user_key`] after the network key.
//! Step 1 then requires exactly that user party in the participant set,
//! besides at least `threshold` key members; a validator-only set is refused
//! here even for a user who opted in to network delegation. The signer
//! derives the [`UserParty`] itself with [`user_party`] (the replay slot
//! from its own adapter's resource claims, the operation from the envelope)
//! and opens the session with
//! [`CryptoProvider::start_user_signing_session`]; the backend claims the
//! `(slot, operation)` pair in this signer's ledger before its share
//! leaves, so a second payload for one operation at another slot, or
//! another operation at this slot, is refused (`ResourceConflict`). Peer
//! messages of a user session carry the network key id, and its one-time
//! record is allocated under the network key.
//!
//! Once a user key is loaded, step 1 refuses (`ScopeMismatch`) any envelope
//! for its network key: validators alone never sign under the network key
//! of a user, because under ECDSA a signature under `X_net` is one under
//! `X_u` on a digest the user computes (`docs/super-wallet-ecdsa-findings.md`,
//! section 5.2). Network-owned funds use a separate key.
//!
//! ## Destination authentication
//!
//! The [`CounterpartyDestination`] is an administrative-quorum-signed object
//! (`OIC/DESTINATION/v1`), and the envelope commits to its hash
//! (`destination_hash`). The signer verifies the quorum with the same admin
//! roots it uses for policies and checks the hash, the intent's destination
//! id/version, the decoded recipient, any bounded template, and (through
//! exact-candidate preview hashes) what approvers saw. A coordinator or
//! console therefore cannot substitute an address under a registered
//! destination id, even under a zero-approval automated rule.
//!
//! ## Generations and rollback (A12, A13)
//!
//! [`Signer::open`] bumps and persists the generation on every open. It also
//! keeps a per-participant *fence key* in the one-time-state ledger whose
//! generation floor is raised to the current generation on every open
//! (`tombstone_generations_before`). On the next open the signer verifies
//! that the ledger still refuses allocations below the previous generation;
//! a ledger restored from before the previous open (or a fresh ledger) does
//! not, and opening fails with `RecoveryRequired`. This relies on the ledger
//! enforcing tombstone floors on allocation, as both ledgers in
//! `oic-one-time-state-ledger` do. Rolling back the generation store *and*
//! the ledger together is not detectable locally (§6.3: local disk state
//! alone does not establish freshness). [`Signer::load_key`] tombstones every
//! unconsumed record of older generations for the key.
//!
//! ## Hashes defined here
//!
//! * [`public_key_hash`] = `SHA256("OIC/PUBLIC_KEY/v1" || CanonicalEncode(PublicKey{scheme, bytes}))`.
//! * [`envelope_body_hash`] = `SHA256("OIC/AUTHORIZATION/v1" || CanonicalEncode(body))` (RFC §3.2).
//! * Abort sentinel = `SHA256("OIC/SIGNER_FENCE/v1" || CanonicalEncode(("session-abort", session_id)))`.
//! * Fence key id = `"oic-signer-fence/" || hex(SHA256("OIC/SIGNER_FENCE/v1" || CanonicalEncode(participant_id)))[..32]`.

mod finalized;
mod generation;
mod trust;
mod verify;

pub use finalized::*;
pub use generation::*;
pub use trust::*;
/// The administrative roster a signer shares with the D1 authority.
pub use oic_policy_kernel::{
    admin_roster, admin_roster_hash, check_admin_roster_order, check_admin_roster_shape, sign_admin_roster, verify_admin_roster, verify_admin_roster_succession,
    AdminRoster,
};

use oic_adapter_api::ChainAdapter;
use oic_authorization_state::{ChangeDirection, ConfigDiff};
use oic_canonical_encoding::{domain_hash, sha256};
use oic_crypto_provider::{
    check_topology, user_key_descriptor, user_key_network, BackendDescriptor, CryptoProvider, NativeNonceSlot, OneTimeStateLedger, OneTimeStateRecord,
    PeerMessage, ProtocolStep, UserKeyId, UserParty,
};
use oic_domain_types::*;
use oic_policy_kernel::Decision;
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use verify::ReceiptBinding;

/// Upper bound on buffered share-round messages per session.
pub const MAX_BUFFERED_MESSAGES: usize = 64;

/// `SHA256("OIC/PUBLIC_KEY/v1" || CanonicalEncode(public_key))` — the
/// envelope's `public_key_hash`.
pub fn public_key_hash(public_key: &PublicKey) -> OicResult<Hash32> {
    domain_hash(domains::PUBLIC_KEY, public_key)
}

/// `SHA256("OIC/AUTHORIZATION/v1" || CanonicalEncode(body))` — what the
/// authority's receipts bind as `envelope_body_hash`.
pub fn envelope_body_hash(body: &AuthorizationEnvelopeBody) -> OicResult<Hash32> {
    domain_hash(domains::AUTHORIZATION, body)
}

fn abort_sentinel(session_id: &SigningSessionId) -> OicResult<Hash32> {
    domain_hash(domains::SIGNER_FENCE, &("session-abort", session_id))
}

/// Ledger key for the rollback-protected floor `name`.
fn floor_key(participant: &ParticipantId, name: &str) -> OicResult<KeyId> {
    let h = domain_hash(domains::SIGNER_FENCE, &(name, participant))?;
    KeyId::new(format!("oic-floor/{}", &h.to_hex()[..32])).ok_or_else(|| OicError::internal("floor key id"))
}

/// Whether `ledger` would allocate under `key` at `value`, i.e. its floor is
/// at most `value`. An allowed probe leaves one unconsumed record.
fn floor_at_most(ledger: &dyn OneTimeStateLedger, key: &KeyId, value: u64, session: &SigningSessionId) -> OicResult<bool> {
    match ledger.allocate(key, Epoch(0), Epoch(value), session) {
        Ok(_) => Ok(true),
        Err(e) if e.code == ErrorCode::ResourceConflict => Ok(false),
        Err(e) => Err(e),
    }
}

/// Bind `hash` to `epoch` the first time this signer accepts that epoch, and
/// refuse any different hash at the same epoch afterwards. The ledger floor
/// only rises, so each of four floors pins 63 bits of the hash exactly: a
/// floor equals `v` when allocation at `v` succeeds and at `v - 1` fails.
fn bind_epoch_hash(ledger: &dyn OneTimeStateLedger, participant: &ParticipantId, generation: Epoch, label: &str, epoch: Epoch, hash: &Hash32) -> OicResult<()> {
    let conflict = || {
        OicError::new(
            ErrorCode::RecoveryRequired,
            format!("{label} {epoch} was already accepted with a different content; a changed one needs a higher epoch"),
        )
    };
    let slug = label.replace(' ', "-");
    for part in 0..4 {
        let key = floor_key(participant, &format!("{label} {} hash part {part}", epoch.0))?;
        let bytes: [u8; 8] = hash.0[part * 8..part * 8 + 8].try_into().map_err(|_| OicError::internal("hash part"))?;
        let value = (u64::from_be_bytes(bytes) >> 1) + 1;
        let session = SigningSessionId::unchecked(format!("oic-floor-{slug}-hash-{}-{part}-generation-{}", epoch.0, generation.0));
        if floor_at_most(ledger, &key, value - 1, &session)? {
            // Floor below `value`: unclaimed (0) or another manifest's smaller part.
            if !floor_at_most(ledger, &key, 0, &session)? {
                return Err(conflict());
            }
            ledger.tombstone_generations_before(&key, Epoch(value))?;
        } else if !floor_at_most(ledger, &key, value, &session)? {
            return Err(conflict());
        }
    }
    Ok(())
}

/// Raise this signer's rollback-protected floor named `name` to `value`.
/// The floor lives in the one-time-state ledger, which detects restore, so
/// restoring older local configuration or state cannot lower it. Fails with
/// `RecoveryRequired` when `value` is below the floor already reached.
fn ratchet_floor(ledger: &dyn OneTimeStateLedger, participant: &ParticipantId, generation: Epoch, name: &str, value: u64) -> OicResult<()> {
    let key = floor_key(participant, name)?;
    let probe = SigningSessionId::unchecked(format!("oic-floor-{name}-{value}-generation-{}", generation.0));
    match ledger.allocate(&key, Epoch(0), Epoch(value), &probe) {
        Ok(_) => {}
        Err(e) if e.code == ErrorCode::ResourceConflict => {
            return Err(OicError::new(
                ErrorCode::RecoveryRequired,
                format!("{name} {value} is older than one this signer already accepted (restored or replayed state)"),
            ))
        }
        Err(e) => return Err(e),
    }
    ledger.tombstone_generations_before(&key, Epoch(value))?;
    Ok(())
}

/// Floor names of the three ordered trust objects.
const ROSTER_EPOCH: &str = "admin roster epoch";
const TRUST_EPOCH: &str = "signer trust epoch";
const ENROLLMENT_EPOCH: &str = "material enrollment epoch";

/// How `value` compares with the floor named `name`: `None` when no value
/// was ever ratcheted, else `value.cmp(floor)`. Probes leave unconsumed
/// records, like [`floor_at_most`].
fn floor_vs(ledger: &dyn OneTimeStateLedger, participant: &ParticipantId, generation: Epoch, name: &str, value: u64) -> OicResult<Option<std::cmp::Ordering>> {
    use std::cmp::Ordering;
    let key = floor_key(participant, name)?;
    let session = SigningSessionId::unchecked(format!("oic-floor-probe-{}-{value}-generation-{}", name.replace(' ', "-"), generation.0));
    if !floor_at_most(ledger, &key, value, &session)? {
        return Ok(Some(Ordering::Less));
    }
    if value > 0 && !floor_at_most(ledger, &key, value - 1, &session)? {
        return Ok(Some(Ordering::Equal));
    }
    Ok(if floor_at_most(ledger, &key, 0, &session)? { None } else { Some(Ordering::Greater) })
}

/// Floor name of the activation time a signer recorded for `change`.
fn activation_floor(change: &TrustChange) -> OicResult<String> {
    Ok(format!("trust change {:?} epoch {} {} activates at", change.kind(), change.epoch().0, &change.hash()?.to_hex()[..16]))
}

/// Floor name of the latest activation time of `change` this signer
/// discarded: a stored copy scheduled at or before it was dropped.
fn discarded_floor(change: &TrustChange) -> OicResult<String> {
    Ok(format!("trust change {:?} epoch {} {} discarded at", change.kind(), change.epoch().0, &change.hash()?.to_hex()[..16]))
}

fn fence_key(participant: &ParticipantId) -> OicResult<KeyId> {
    let h = domain_hash(domains::SIGNER_FENCE, participant)?;
    KeyId::new(format!("oic-signer-fence/{}", &h.to_hex()[..32])).ok_or_else(|| OicError::internal("fence key id"))
}

/// The network key and [`UserParty`] of a session for a super wallet user
/// key, or `None` when `key` is not a user key descriptor.
///
/// Use: every party that takes part in or records a user session derives
/// the party this way from data it verified itself, never from a value a
/// coordinator supplies: the signer from its own adapter's
/// `VerifiedOperation`, the coordinator and the user endpoint from the
/// candidate they built or re-verified. The user key comes from
/// `body.key_id`, the replay slot from `verified.claims.resources`
/// ([`NativeNonceSlot::from_resources`]) and the operation from
/// `body.operation_family_id`. Refuses (`ScopeMismatch`) a body for another
/// key than `key`, and (`UnsupportedCapability`) a transaction that claims
/// other than exactly one replay resource.
///
/// ```
/// # use oic_domain_types::*;
/// # fn demo(body: &AuthorizationEnvelopeBody, key: &KeyDescriptor, verified: &VerifiedOperation) -> OicResult<()> {
/// if let Some((network_key_id, party)) = oic_signer::user_party(body, key, verified)? {
///     assert_eq!(party.key.key_id(), body.key_id);
///     let _ = network_key_id;
/// }
/// # Ok(()) }
/// ```
pub fn user_party(body: &AuthorizationEnvelopeBody, key: &KeyDescriptor, verified: &VerifiedOperation) -> OicResult<Option<(KeyId, UserParty)>> {
    let Some(network) = user_key_network(key) else { return Ok(None) };
    if body.key_id != key.key_id {
        return Err(OicError::scope("envelope key id differs from the user key descriptor"));
    }
    let user = UserKeyId::parse(&key.key_id)?;
    let slot = NativeNonceSlot::from_resources(&verified.claims.resources)?;
    Ok(Some((network, UserParty::new(user, slot, body.operation_family_id.clone()))))
}

/// Who this signer instance is: its participant id and the institution and
/// environment it serves. Configure it out of band and pass it to
/// [`Signer::open`]; envelopes for another institution or environment fail
/// with `ScopeMismatch`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignerIdentity {
    /// This signer's participant id; it must be in the key's participant set.
    pub participant_id: ParticipantId,
    /// Institution this signer serves.
    pub institution_id: InstitutionId,
    /// Environment this signer serves.
    pub environment_id: EnvironmentId,
}

/// Everything the signer trusts, configured out of band (never from the coordinator).
#[derive(Clone, Debug)]
pub struct TrustRoots {
    /// The institution's administrators and quorum in force, shared with the
    /// D1 authority. Every administrative object below, and every policy and
    /// destination, carries a quorum of it. [`Signer::open`] refuses a roster
    /// newer than the one this signer last put in force; change it with
    /// [`Signer::propose_trust_change`].
    pub admin_roster: AdminRoster,
    /// The admin-quorum-signed governance (D1 authority key, approvers),
    /// verifier builds, chain profiles and
    /// privilege-expansion delay in force. [`Signer::open`] verifies it and
    /// refuses one newer than the configuration this signer last put in
    /// force; change it with [`Signer::propose_trust_change`].
    pub trust_config: SignerTrustConfig,
    /// The institution's admin-quorum-signed enrollment of asset, wallet,
    /// vault, and key descriptor hashes. The envelope's `asset_hash`,
    /// `wallet_hash`, `vault_hash`, and `key_descriptor_hash` must each be in
    /// it. The envelope hashes alone only bind the signer to what the
    /// envelope producer chose; the enrollment binds them to what the
    /// administrative quorum enrolled, so a compromised D1 coordinator cannot
    /// add a forged record. Its trust anchor is `admin_roster`, the same
    /// keys that sign destinations and policy. [`Signer::open`]
    /// verifies the quorum. `None` fails closed. A newer one reaches a
    /// running signer through [`Signer::propose_trust_change`], which applies
    /// the `trust_config` delay to an enrollment that adds records.
    pub enrolled_materials: Option<MaterialEnrollment>,
    /// Tolerated clock difference when checking receipt `issued_at` and
    /// finalized log timestamps.
    pub max_clock_skew_seconds: u64,
}

impl TrustRoots {
    /// The governance in force.
    pub fn governance(&self) -> &SignerGovernance {
        &self.trust_config.governance
    }
}

/// The objects an envelope commits to, delivered alongside it.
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
    /// The key descriptor; must equal the key loaded with [`Signer::load_key`].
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

/// Configuration checks shared by [`Signer::open`] and [`PolicyVerifier::new`].
fn check_roots(
    institution_id: &InstitutionId,
    environment_id: &EnvironmentId,
    roots: &TrustRoots,
    adapters: &BTreeMap<AdapterId, Arc<dyn ChainAdapter>>,
) -> OicResult<()> {
    let r = &roots.admin_roster;
    oic_policy_kernel::verify_admin_roster(r, institution_id, environment_id)?;
    verify_signer_trust_config(&roots.trust_config, r, institution_id, environment_id)?;
    if let Some(e) = &roots.enrolled_materials {
        if &e.institution_id != institution_id || &e.environment_id != environment_id {
            return Err(OicError::invalid_request("material enrollment belongs to another institution or environment"));
        }
        oic_policy_kernel::verify_material_enrollment_admin_signatures(e, &r.admin_keys, r.admin_quorum)?;
    }
    for (id, a) in adapters {
        let m = a.manifest();
        if &m.adapter_id != id {
            return Err(OicError::invalid_request(format!("adapter registered as {id} reports id {}", m.adapter_id)));
        }
    }
    Ok(())
}

/// A keyless verifier: the signer's own envelope checks without a share,
/// one-time ledger, or authority receipt (RFC 0003 §2 verifier role, §5 step 2).
///
/// Use it on a node that signs verification attestations. Build it once with
/// [`PolicyVerifier::new`] from the same out-of-band [`TrustRoots`] and pinned
/// adapters a signer would use, then call [`PolicyVerifier::evaluate`] with the
/// envelope body a coordinator proposes and the objects it commits to. It runs
/// steps 1 to 7 of [`Signer::verify_envelope`] (the crate docs list them),
/// except the two that need a signer: the loaded-key check and the
/// participant-set checks. It returns the kernel decision instead of enforcing
/// it, so `Deny` and `RequireApprovals` are results, not errors; a body or
/// materials set that fails any binding check is an error and must not be
/// attested. It never reserves, releases, or signs, and its result is not an
/// authorization: signers still verify everything themselves.
///
/// Approval grants are verified against the governance's approvers (the D1 profile).
///
/// `oic_service_signer_net::attest::Attestor` wraps it to answer
/// `VerificationRequest`s; `services/signer-net/tests/attestation.rs` shows
/// both decisions and a refused forged body.
pub struct PolicyVerifier {
    institution_id: InstitutionId,
    environment_id: EnvironmentId,
    roots: TrustRoots,
    adapters: BTreeMap<AdapterId, Arc<dyn ChainAdapter>>,
}

/// What [`PolicyVerifier::evaluate`] derived from one body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyEvaluation {
    /// The pinned adapter's own decoding of the candidate bytes.
    pub verified: VerifiedOperation,
    /// The kernel's decision, with the body's grants and local exposure only.
    pub decision: Decision,
}

impl PolicyVerifier {
    /// Refuses an unsatisfiable administrative quorum, a material enrollment
    /// for another institution or without its quorum, and an adapter whose
    /// manifest id differs from its key, exactly as [`Signer::open`] does.
    pub fn new(
        institution_id: InstitutionId,
        environment_id: EnvironmentId,
        roots: TrustRoots,
        adapters: BTreeMap<AdapterId, Arc<dyn ChainAdapter>>,
    ) -> OicResult<Self> {
        check_roots(&institution_id, &environment_id, &roots, &adapters)?;
        Ok(Self { institution_id, environment_id, roots, adapters })
    }

    /// Run the signer's checks 1 to 7 on `body` and `materials` at `now`.
    ///
    /// Errors carry the same stable codes a signer returns for that check,
    /// such as `ScopeMismatch` for unenrolled materials or `StaleEvidence`.
    pub fn evaluate(&self, body: &AuthorizationEnvelopeBody, materials: &SigningMaterials, now: UnixSeconds) -> OicResult<PolicyEvaluation> {
        let derived =
            verify::derive((&self.institution_id, &self.environment_id), &self.roots, &self.adapters, body, materials, now, &self.roots.governance().approvers)?;
        Ok(PolicyEvaluation { verified: derived.verified, decision: derived.decision })
    }

    /// The pinned adapters, keyed by adapter id.
    pub fn adapters(&self) -> &BTreeMap<AdapterId, Arc<dyn ChainAdapter>> {
        &self.adapters
    }
}

/// Result of a successful [`Signer::verify_envelope`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedEnvelope {
    /// [`envelope_body_hash`] of the verified body.
    pub envelope_body_hash: Hash32,
    /// The pinned adapter's own decoding of the candidate.
    pub verified: VerifiedOperation,
    /// The policy kernel decision; always `Allow` here.
    pub decision: Decision,
    /// Approvers whose grants were verified.
    pub approvers: Vec<CredentialId>,
    /// The payloads this key signs, in the adapter's payload order: one for
    /// most chains, one per input for a multi-input Bitcoin spend (RFC 0001
    /// §3.3). Never empty.
    pub payloads: Vec<NativeSigningPayload>,
}

impl VerifiedEnvelope {
    /// The only payload this key signs; `UnsupportedCapability` for a
    /// multi-payload envelope, which needs [`Signer::open_payload_sessions`].
    pub fn single_payload(&self) -> OicResult<&NativeSigningPayload> {
        match self.payloads.as_slice() {
            [one] => Ok(one),
            _ => Err(OicError::unsupported(format!(
                "the envelope carries {} signing payloads for this key; this path signs exactly one",
                self.payloads.len()
            ))),
        }
    }
}

/// The backend session id of payload `payload_index` of an envelope whose
/// `signer_session_id` is `envelope_session` and which carries
/// `payload_count` payloads for the key: the envelope's own session id for a
/// single payload (unchanged wire format), `<session>#p<index>` otherwise.
/// Every payload session is bound to the same envelope and released by the
/// same authority receipt; see [`Signer::open_payload_sessions`].
pub fn payload_session_id(envelope_session: &SigningSessionId, payload_index: u16, payload_count: usize) -> OicResult<SigningSessionId> {
    if payload_count == 1 {
        return Ok(envelope_session.clone());
    }
    SigningSessionId::new(format!("{envelope_session}#p{payload_index}"))
        .ok_or_else(|| OicError::invalid_request("the signer session id is too long to derive per-payload session ids"))
}

/// Audit events. They never carry secrets, shares, or transcript payloads.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignerEvent {
    /// The instance opened under `generation`.
    Opened { generation: SignerGeneration },
    /// A widening trust change passed its quorum check and waits until
    /// `activates_at`; `widening` lists the diff paths that widen.
    TrustChangeScheduled { kind: TrustChangeKind, epoch: Epoch, hash: Hash32, activates_at: UnixSeconds, widening: Vec<String> },
    /// A trust change is in force from now on.
    TrustChangeActivated { kind: TrustChangeKind, epoch: Epoch, hash: Hash32 },
    /// A scheduled trust change was dropped: a newer proposal of the same
    /// kind replaced it, or it no longer applies to the trust in force.
    TrustChangeDiscarded { kind: TrustChangeKind, epoch: Epoch, hash: Hash32, reason: String },
    /// An envelope passed every check for `session`.
    EnvelopeVerified { envelope_body_hash: Hash32, session: SigningSessionId },
    /// An envelope failed a check; `code` is the stable error code.
    EnvelopeRejected { code: ErrorCode, detail: String },
    /// A signing session started, with its one-time record.
    SessionOpened { session: SigningSessionId, envelope_body_hash: Hash32, record_id: Option<String> },
    /// A release was accepted and buffered messages fed to the backend.
    Released { session: SigningSessionId, release_commit_sequence: u64 },
    /// A share or signature left the signer after its record was consumed.
    ShareProduced { session: SigningSessionId, record_id: Option<String> },
    /// A session aborted; its record is burned.
    Aborted { session: SigningSessionId, reason: String },
}

/// Callback that receives every [`SignerEvent`]; install it with
/// [`Signer::with_event_sink`] and forward events to the audit log.
pub type EventSink = Arc<dyn Fn(SignerEvent) + Send + Sync>;

struct SessionRecord {
    envelope_body_hash: Hash32,
    /// The envelope's `signer_session_id`, which receipts bind; differs from
    /// the record's own id for a payload session of a multi-payload envelope.
    envelope_session: SigningSessionId,
    authorization: SessionAuthorization,
    key_id: KeyId,
    key_epoch: Epoch,
    public_key: PublicKey,
    payload: NativeSigningPayload,
    payload_hash: Hash32,
    participants: Vec<ParticipantId>,
    record: Option<OneTimeStateRecord>,
    released: bool,
    output_produced: bool,
    aborted: Option<String>,
    buffered: Vec<PeerMessage>,
}

/// The D1 authority key a session's Reserved receipt verified under. Its
/// Release receipt is checked against the same key, so an authority-key
/// trust change activating mid-session does not strand it.
#[derive(Clone, Debug)]
pub(crate) struct D1Authority {
    pub(crate) key_id: KeyId,
    pub(crate) pubkey: ed25519_dalek::VerifyingKey,
}

#[derive(Clone)]
enum SessionAuthorization {
    D1(Box<AuthorityReceiptBody>, Box<D1Authority>),
    D2(Box<AuthorizationEnvelopeBody>),
}

/// Ledger wrapper that records the allocations a backend makes during
/// `start_signing_session`, so the signer learns the session's record id
/// without trusting the backend to report it.
struct CapturingLedger<'a> {
    inner: &'a dyn OneTimeStateLedger,
    allocated: Mutex<Vec<OneTimeStateRecord>>,
}

impl OneTimeStateLedger for CapturingLedger<'_> {
    fn allocate(&self, key_id: &KeyId, key_epoch: Epoch, generation: Epoch, session_id: &SigningSessionId) -> OicResult<OneTimeStateRecord> {
        let r = self.inner.allocate(key_id, key_epoch, generation, session_id)?;
        self.allocated.lock().push(r.clone());
        Ok(r)
    }
    fn consume(&self, record_id: &str, message_hash: Hash32) -> OicResult<()> {
        self.inner.consume(record_id, message_hash)
    }
    fn get(&self, record_id: &str) -> OicResult<Option<OneTimeStateRecord>> {
        self.inner.get(record_id)
    }
    fn tombstone_generations_before(&self, key_id: &KeyId, generation: Epoch) -> OicResult<u64> {
        self.inner.tombstone_generations_before(key_id, generation)
    }
}

/// One participant's signer instance. See the crate docs.
///
///
/// How to use it: [`Signer::open`] with the identity, trust roots, pinned
/// adapters, backend, ledger and generation store; [`Signer::load_key`] for
/// each sealed share; then per operation [`Signer::open_session`] with the
/// envelope (which carries the `Reserved` receipt) and the materials,
/// [`Signer::receive`] each peer
/// message, [`Signer::release`] with the `Release` receipt, and on one
/// participant [`Signer::aggregate`]. For a replicated (D2) authority, call
/// [`Signer::with_finalized_authority`] first and use
/// [`Signer::open_finalized_session`] and [`Signer::release_finalized`].
///
/// Tests: `happy_path_signs_after_release_and_evm_accepts_signature` in
/// `tests/evm.rs` (and the A-numbered refusals beside it),
/// `frost_2_of_3_happy_path_produces_solana_accepted_signature` in
/// `tests/solana.rs`, and
/// `cggmp24_round_3_waits_for_release_and_the_evm_adapter_accepts_the_signature`
/// in `tests/evm_threshold.rs`.
pub struct Signer {
    identity: SignerIdentity,
    /// Replaced only by an activated trust change
    /// ([`Signer::propose_trust_change`], [`Signer::activate_due_trust_changes`]).
    roots: RwLock<Arc<TrustRoots>>,
    /// Widening trust changes waiting for their delay, one per kind.
    pending_trust: Mutex<BTreeMap<TrustChangeKind, ScheduledTrustChange>>,
    /// Where scheduled trust changes survive a restart; `None` keeps them
    /// in memory only.
    trust_store: Option<Arc<dyn TrustChangeStore>>,
    adapters: BTreeMap<AdapterId, Arc<dyn ChainAdapter>>,
    provider: Arc<dyn CryptoProvider>,
    backend: BackendDescriptor,
    ledger: Arc<dyn OneTimeStateLedger>,
    generation: Epoch,
    keys: Mutex<BTreeMap<KeyId, KeyDescriptor>>,
    peer_generations: Mutex<BTreeMap<ParticipantId, Epoch>>,
    sessions: Mutex<BTreeMap<SigningSessionId, SessionRecord>>,
    finalized: Option<FinalizedAuthority>,
    sink: Option<EventSink>,
}

impl Signer {
    /// Open a signer instance: validate configuration, check the ledger is
    /// not older than the previous open (else `RecoveryRequired`), and bump
    /// and persist the generation (A12: a clone/restore starts a new
    /// generation).
    pub fn open(
        identity: SignerIdentity,
        roots: TrustRoots,
        adapters: BTreeMap<AdapterId, Arc<dyn ChainAdapter>>,
        provider: Arc<dyn CryptoProvider>,
        ledger: Arc<dyn OneTimeStateLedger>,
        generation_store: Arc<dyn GenerationStore>,
    ) -> OicResult<Signer> {
        check_roots(&identity.institution_id, &identity.environment_id, &roots, &adapters)?;
        let backend = provider.capabilities();
        let prev = generation_store.load()?;
        let generation = match prev {
            None => Epoch(1),
            Some(p) => Epoch(p.0.checked_add(1).ok_or_else(|| OicError::internal("signer generation exhausted"))?),
        };
        let fence = fence_key(&identity.participant_id)?;
        if let Some(p) = prev.filter(|p| p.0 > 0) {
            let probe_session = SigningSessionId::unchecked(format!("oic-signer-fence-probe-{}", p.0));
            match ledger.allocate(&fence, Epoch(0), Epoch(p.0 - 1), &probe_session) {
                Ok(_) => {
                    return Err(OicError::new(
                        ErrorCode::RecoveryRequired,
                        format!("one-time-state ledger does not carry the fence of generation {p}: it is older than the last signer open (restored or replaced)"),
                    ))
                }
                Err(e) if e.code == ErrorCode::ResourceConflict => {}
                Err(e) => return Err(e),
            }
        }
        ledger.tombstone_generations_before(&fence, generation)?;
        let participant = &identity.participant_id;
        // The roster and trust configuration in force: an open may start
        // each sequence or reload the object the signer last put in force,
        // never skip ahead (that would bypass the widening delay).
        let tc = &roots.trust_config;
        let ordered = [
            (ROSTER_EPOCH, roots.admin_roster.roster_epoch, oic_policy_kernel::admin_roster_hash(&roots.admin_roster)?),
            (TRUST_EPOCH, tc.config_epoch, signer_trust_hash(tc)?),
        ];
        for (label, epoch, hash) in ordered {
            match floor_vs(ledger.as_ref(), participant, generation, label, epoch.0)? {
                Some(std::cmp::Ordering::Greater) => {
                    return Err(OicError::new(
                        ErrorCode::RecoveryRequired,
                        format!("{label} {epoch} is newer than the one this signer put in force; open with the one in force and propose this one with propose_trust_change"),
                    ))
                }
                _ => ratchet_floor(ledger.as_ref(), participant, generation, label, epoch.0)?,
            }
            bind_epoch_hash(ledger.as_ref(), participant, generation, label, epoch, &hash)?;
        }
        if let Some(e) = &roots.enrolled_materials {
            // A newer enrollment at open skips the delay, so it is accepted
            // only when the trust in force sets none.
            if tc.privilege_expansion_delay_seconds > 0
                && floor_vs(ledger.as_ref(), participant, generation, ENROLLMENT_EPOCH, e.enrollment_epoch.0)? == Some(std::cmp::Ordering::Greater)
            {
                return Err(OicError::new(
                    ErrorCode::RecoveryRequired,
                    format!(
                        "material enrollment epoch {} is newer than the one this signer put in force and a privilege-expansion delay is set; open with the enrollment in force and propose this one with propose_trust_change",
                        e.enrollment_epoch
                    ),
                ));
            }
            // An older, still validly signed enrollment would re-enroll records a newer one revoked.
            ratchet_floor(ledger.as_ref(), participant, generation, ENROLLMENT_EPOCH, e.enrollment_epoch.0)?;
            bind_epoch_hash(ledger.as_ref(), participant, generation, ENROLLMENT_EPOCH, e.enrollment_epoch, &oic_policy_kernel::material_enrollment_hash(e)?)?;
        }
        generation_store.store(generation)?;
        Ok(Signer {
            identity,
            roots: RwLock::new(Arc::new(roots)),
            pending_trust: Mutex::new(BTreeMap::new()),
            trust_store: None,
            adapters,
            provider,
            backend,
            ledger,
            generation,
            keys: Mutex::new(BTreeMap::new()),
            peer_generations: Mutex::new(BTreeMap::new()),
            sessions: Mutex::new(BTreeMap::new()),
            finalized: None,
            sink: None,
        })
    }

    /// Install an audit hook. Emits `Opened` immediately.
    pub fn with_event_sink(mut self, sink: EventSink) -> Self {
        sink(SignerEvent::Opened { generation: SignerGeneration(self.generation) });
        self.sink = Some(sink);
        self
    }

    fn emit(&self, events: Vec<SignerEvent>) {
        if let Some(s) = &self.sink {
            for e in events {
                s(e);
            }
        }
    }

    /// Raise the rollback-protected floor `name` to `value`. Used by the
    /// signer domain for state kept outside the signer, such as the local
    /// halt sequence.
    ///
    /// The floor lives in the one-time-state ledger, which detects restore,
    /// so restoring older local configuration or state cannot lower it.
    /// Fails with `RecoveryRequired` when `value` is below the floor already
    /// reached.
    pub fn ratchet_floor(&self, name: &str, value: u64) -> OicResult<()> {
        ratchet_floor(self.ledger.as_ref(), &self.identity.participant_id, self.generation, name, value)
    }

    /// This instance's generation, bumped and persisted by [`Signer::open`];
    /// peers fence messages from older generations.
    pub fn generation(&self) -> Epoch {
        self.generation
    }

    /// The local backend's capabilities, never supplied by a network peer.
    pub fn backend(&self) -> &BackendDescriptor {
        &self.backend
    }

    /// Whether `provider` is the very instance this signer was opened with
    /// (same allocation, not just the same participant). Signer-core checks
    /// it so ceremony steps and per-user state checks run on the provider
    /// that signs.
    pub fn uses_provider<T: ?Sized>(&self, provider: &Arc<T>) -> bool {
        std::ptr::addr_eq(Arc::as_ptr(&self.provider), Arc::as_ptr(provider))
    }

    /// The verifier build hash of every adapter linked into this signer, in
    /// adapter-id order: the build this process actually runs, read from
    /// each adapter's compiled-in manifest, never from an envelope or peer.
    ///
    /// Use: signer-core compares these with its roster entry's
    /// `approved_build_hashes` at open and refuses to start on an unlisted
    /// build (RFC 0003 §7), then advertises the first one in `Hello`.
    /// `services/signer-core/tests/network.rs::core_refuses_to_start_on_an_unlisted_build`
    /// shows the refusal.
    pub fn verifier_builds(&self) -> Vec<(AdapterId, Hash32)> {
        self.adapters.iter().map(|(id, adapter)| (id.clone(), adapter.manifest().verifier_build_hash)).collect()
    }

    /// This instance's participant identity (configured at open).
    pub fn identity(&self) -> &SignerIdentity {
        &self.identity
    }

    /// The trust roots in force (as opened, with every activated trust
    /// change applied).
    pub(crate) fn roots(&self) -> Arc<TrustRoots> {
        self.roots.read().clone()
    }

    /// The administrative roster in force. Store it where the next
    /// [`Signer::open`] reads its [`TrustRoots`]: an open with an older one
    /// is refused, and so is one with a newer one this signer has not put in
    /// force.
    pub fn admin_roster(&self) -> AdminRoster {
        self.roots.read().admin_roster.clone()
    }

    /// The signer trust configuration in force. Store it where the next
    /// open reads it, as for [`Signer::admin_roster`].
    pub fn trust_config(&self) -> SignerTrustConfig {
        self.roots.read().trust_config.clone()
    }

    /// The material enrollment in force, if the signer has one. Store it
    /// with [`Signer::trust_config`].
    pub fn material_enrollment(&self) -> Option<MaterialEnrollment> {
        self.roots.read().enrolled_materials.clone()
    }

    /// Widening trust changes waiting for their delay.
    pub fn scheduled_trust_changes(&self) -> Vec<TrustChangeOutcome> {
        self.pending_trust.lock().values().map(|p| p.outcome.clone()).collect()
    }

    /// Propose a newer admin-signed [`SignerTrustConfig`] or
    /// [`MaterialEnrollment`] to this running signer (RFC 0001 §4.2).
    ///
    /// The signer checks the administrative quorum under the governance in
    /// force, the institution and environment, and the order: a
    /// trust configuration must be exactly one epoch above the one in force
    /// and name its hash as `previous_config_hash` (`Conflict` otherwise),
    /// an enrollment must have a higher epoch (`Conflict`). It then diffs
    /// the change against the object in force. A narrowing change applies
    /// at once. A widening one is scheduled for the in-force configuration's
    /// `privilege_expansion_delay_seconds` after `now` and applied by
    /// [`Signer::activate_due_trust_changes`]; with no delay it applies at
    /// once. A new proposal of the same kind replaces a scheduled one, and
    /// repeating the scheduled one keeps its activation time. Repeating the
    /// object in force is a no-op reported as active.
    ///
    /// `now` is the signer host's clock, never a time a peer or coordinator
    /// supplies. Scheduled changes live in memory unless a store is installed
    /// with [`Signer::with_trust_change_store`], which keeps their original
    /// activation time across a restart.
    ///
    /// A [`SignerTrustConfig`] must also carry a quorum of the administrators
    /// in force (who authorize their replacement) besides a quorum of its
    /// own. Its governance must still carry the material enrollment in force:
    /// a configuration under which that enrollment lacks an administrative
    /// quorum (for example one removing an administrator who signed it) is
    /// refused with `InvalidSignature`; have the remaining administrators sign
    /// a newer enrollment first. Activation raises a
    /// rollback-protected floor for the epoch in the one-time ledger and
    /// binds the hash to it, so an older or different object at that epoch
    /// is refused later. Sessions already verified keep running: a D1
    /// session checks its Release receipt against the authority key its
    /// Reserved receipt verified under, even after an authority-key change.
    ///
    /// Verify: `cargo test -p oic-signer --test trust_changes`
    pub fn propose_trust_change(&self, change: TrustChange, now: UnixSeconds) -> OicResult<TrustChangeOutcome> {
        let mut roots = self.roots.write();
        let hash = change.hash()?;
        let kind = change.kind();
        let in_force = match &change {
            TrustChange::AdminRoster(r) => **r == roots.admin_roster,
            TrustChange::SignerTrust(c) => **c == roots.trust_config,
            TrustChange::MaterialEnrollment(e) => roots.enrolled_materials.as_ref() == Some(e),
        };
        if in_force {
            return Ok(TrustChangeOutcome { kind, epoch: change.epoch(), hash, diff: ConfigDiff::from_entries(vec![]), state: TrustChangeState::Active { at: now } });
        }
        let (next, diff) = self.check_trust_change(&roots, &change)?;
        let mut pending = self.pending_trust.lock();
        if let Some(p) = pending.get(&kind) {
            if p.outcome.hash == hash {
                // An earlier store write may have failed: write again, so a
                // successful repeat means the schedule survives a restart.
                let outcome = p.outcome.clone();
                self.persist_scheduled(&pending)?;
                return Ok(outcome);
            }
        }
        let mut events = Vec::new();
        if let Some(old) = pending.get(&kind) {
            self.ratchet_discarded(old)?;
        }
        if let Some(old) = pending.remove(&kind) {
            events.push(SignerEvent::TrustChangeDiscarded {
                kind,
                epoch: old.outcome.epoch,
                hash: old.outcome.hash,
                reason: format!("replaced by the proposal of epoch {}", change.epoch()),
            });
        }
        let delay = roots.trust_config.privilege_expansion_delay_seconds;
        let outcome = if diff.direction == ChangeDirection::Widening && delay > 0 {
            let earliest = UnixSeconds(now.0.checked_add(delay).ok_or_else(|| OicError::invalid_request("delay overflows"))?);
            let activates_at = self.after_discarded(&change, earliest)?;
            let outcome = TrustChangeOutcome { kind, epoch: change.epoch(), hash, diff, state: TrustChangeState::Scheduled { activates_at } };
            events.push(SignerEvent::TrustChangeScheduled {
                kind,
                epoch: change.epoch(),
                hash,
                activates_at,
                widening: outcome.diff.entries.iter().filter(|e| e.widens).map(|e| e.path.clone()).collect(),
            });
            self.ratchet_activation(&change, activates_at)?;
            pending.insert(kind, ScheduledTrustChange { change, outcome: outcome.clone() });
            outcome
        } else {
            self.put_in_force(&mut roots, &change, next)?;
            events.push(SignerEvent::TrustChangeActivated { kind, epoch: change.epoch(), hash });
            TrustChangeOutcome { kind, epoch: change.epoch(), hash, diff, state: TrustChangeState::Active { at: now } }
        };
        self.persist_scheduled(&pending)?;
        drop(pending);
        drop(roots);
        self.emit(events);
        Ok(outcome)
    }

    /// Apply every scheduled trust change whose `activates_at` is at or
    /// before `now` (the signer host's clock) and return them. A scheduled
    /// change that no longer applies to the trust in force (for example a
    /// newer enrollment went in force first) is discarded with a
    /// `TrustChangeDiscarded` event instead.
    pub fn activate_due_trust_changes(&self, now: UnixSeconds) -> OicResult<Vec<TrustChangeOutcome>> {
        let mut roots = self.roots.write();
        let mut pending = self.pending_trust.lock();
        let due: Vec<TrustChangeKind> =
            pending.iter().filter(|(_, p)| matches!(p.outcome.state, TrustChangeState::Scheduled { activates_at } if activates_at <= now)).map(|(k, _)| *k).collect();
        let mut events = Vec::new();
        let mut activated = Vec::new();
        let mut failed = None;
        for kind in due {
            let Some(p) = pending.remove(&kind) else { continue };
            let (epoch, hash) = (p.outcome.epoch, p.outcome.hash);
            match self.check_trust_change(&roots, &p.change) {
                Ok((next, _)) => match self.put_in_force(&mut roots, &p.change, next) {
                    Ok(()) => {
                        events.push(SignerEvent::TrustChangeActivated { kind, epoch, hash });
                        activated.push(TrustChangeOutcome { state: TrustChangeState::Active { at: now }, ..p.outcome });
                    }
                    // Still scheduled: the next call tries again.
                    Err(e) => {
                        pending.insert(kind, p);
                        failed = Some(e);
                        break;
                    }
                },
                Err(e) => match self.ratchet_discarded(&p) {
                    Ok(()) => events.push(SignerEvent::TrustChangeDiscarded { kind, epoch, hash, reason: e.detail }),
                    Err(e) => {
                        pending.insert(kind, p);
                        failed = Some(e);
                        break;
                    }
                },
            }
        }
        self.persist_scheduled(&pending)?;
        if let Some(e) = failed {
            drop(pending);
            drop(roots);
            self.emit(events);
            return Err(e);
        }
        drop(pending);
        drop(roots);
        self.emit(events);
        Ok(activated)
    }

    /// Drop the scheduled change of `kind` if its hash is `hash`, with a
    /// `TrustChangeDiscarded` event giving `reason`; returns whether one was
    /// dropped. For a deployment whose administrators' proposal record
    /// superseded or rejected a change this signer still holds scheduled
    /// (say the process stopped before the replacement reached it). Dropping
    /// a scheduled widening change grants nothing: proposed again, it waits
    /// the full delay.
    ///
    /// Verify: `cargo test -p oic-signer --test trust_changes discard`
    pub fn discard_scheduled_trust_change(&self, kind: TrustChangeKind, hash: Hash32, reason: &str) -> OicResult<bool> {
        let mut pending = self.pending_trust.lock();
        let Some(p) = pending.get(&kind).filter(|p| p.outcome.hash == hash) else { return Ok(false) };
        let epoch = p.outcome.epoch;
        // A restored copy of the store must not bring it back.
        self.ratchet_discarded(p)?;
        // Keep the entry until the store no longer holds it, so a retry after
        // a failed write writes again rather than reporting nothing to drop.
        let removed = pending.remove(&kind).expect("found above");
        if let Err(e) = self.persist_scheduled(&pending) {
            pending.insert(kind, removed);
            return Err(e);
        }
        drop(pending);
        self.emit(vec![SignerEvent::TrustChangeDiscarded { kind, epoch, hash, reason: reason.into() }]);
        Ok(true)
    }

    /// Validate `change` against `roots` and return the roots it would
    /// produce and its diff against the object in force.
    fn check_trust_change(&self, roots: &TrustRoots, change: &TrustChange) -> OicResult<(TrustRoots, ConfigDiff)> {
        let mut next = TrustRoots::clone(roots);
        let diff = match change {
            TrustChange::AdminRoster(r) => {
                let current = &roots.admin_roster;
                oic_policy_kernel::verify_admin_roster_succession(current, r)?;
                next.admin_roster = AdminRoster::clone(r);
                oic_authorization_state::admin_roster_diff(current, r)
            }
            TrustChange::SignerTrust(c) => {
                let current = &roots.trust_config;
                verify_signer_trust_succession(current, c, &roots.admin_roster)?;
                next.trust_config = SignerTrustConfig::clone(c);
                signer_trust_diff(Some(current), c)
            }
            TrustChange::MaterialEnrollment(e) => {
                let current =
                    roots.enrolled_materials.as_ref().ok_or_else(|| OicError::invalid_request("this signer was opened without a material enrollment"))?;
                if e.enrollment_epoch <= current.enrollment_epoch {
                    return Err(OicError::new(
                        ErrorCode::Conflict,
                        format!("material enrollment epoch {} is not newer than the epoch {} in force", e.enrollment_epoch, current.enrollment_epoch),
                    ));
                }
                next.enrolled_materials = Some(e.clone());
                oic_authorization_state::material_enrollment_diff(current, e)
            }
        };
        check_roots(&self.identity.institution_id, &self.identity.environment_id, &next, &self.adapters)?;
        Ok((next, diff))
    }

    /// Durably replace the stored scheduled changes with `pending`.
    fn persist_scheduled(&self, pending: &BTreeMap<TrustChangeKind, ScheduledTrustChange>) -> OicResult<()> {
        match &self.trust_store {
            Some(store) => store.store(&pending.values().cloned().collect::<Vec<_>>()),
            None => Ok(()),
        }
    }

    /// Record in the one-time ledger that `scheduled` was discarded, so a
    /// store copy of it, restored or never rewritten, is dropped at reload
    /// instead of activating. A later schedule of the same change activates
    /// later and is unaffected; the floor only rises.
    fn ratchet_discarded(&self, scheduled: &ScheduledTrustChange) -> OicResult<()> {
        let TrustChangeState::Scheduled { activates_at } = scheduled.outcome.state else { return Ok(()) };
        let name = discarded_floor(&scheduled.change)?;
        let participant = &self.identity.participant_id;
        match floor_vs(self.ledger.as_ref(), participant, self.generation, &name, activates_at.0)? {
            Some(std::cmp::Ordering::Less | std::cmp::Ordering::Equal) => Ok(()),
            _ => ratchet_floor(self.ledger.as_ref(), participant, self.generation, &name, activates_at.0),
        }
    }

    /// `earliest`, or one second after the latest activation time this
    /// signer discarded for `change` when that is not earlier: a reload
    /// drops a stored copy scheduled at or before the discarded time, so a
    /// new schedule of the same change must activate strictly after it.
    fn after_discarded(&self, change: &TrustChange, earliest: UnixSeconds) -> OicResult<UnixSeconds> {
        use std::cmp::Ordering;
        let (ledger, participant, name) = (self.ledger.as_ref(), &self.identity.participant_id, discarded_floor(change)?);
        let floor = match floor_vs(ledger, participant, self.generation, &name, earliest.0)? {
            Some(Ordering::Equal) => earliest.0,
            // The floor is above `earliest`: find it (it only rises, so
            // `lo` stays at or below it and `hi` above it).
            Some(Ordering::Less) => {
                let (mut lo, mut hi) = (earliest.0 + 1, u64::MAX);
                loop {
                    let mid = lo + (hi - lo) / 2;
                    match floor_vs(ledger, participant, self.generation, &name, mid)? {
                        Some(Ordering::Equal) => break mid,
                        Some(Ordering::Less) => lo = mid + 1,
                        _ => hi = mid - 1,
                    }
                }
            }
            _ => return Ok(earliest),
        };
        Ok(UnixSeconds(floor.checked_add(1).ok_or_else(|| OicError::invalid_request("activation time overflows"))?))
    }

    /// Raise a rollback-protected floor for `change`'s activation time, so a
    /// store edited (or restored) to an earlier time is refused.
    fn ratchet_activation(&self, change: &TrustChange, activates_at: UnixSeconds) -> OicResult<()> {
        ratchet_floor(self.ledger.as_ref(), &self.identity.participant_id, self.generation, &activation_floor(change)?, activates_at.0)
    }

    /// Keep scheduled trust changes in `store` from now on, and reload the
    /// ones it holds with their original activation times.
    ///
    /// Call it right after [`Signer::open`], before proposing changes, with
    /// a store that outlives the process ([`FileTrustChangeStore`]). Each
    /// stored change is checked again against the trust in force (quorum,
    /// order, scope) and its diff recomputed; one that no longer applies,
    /// for example because a newer object went in force, is dropped with a
    /// `TrustChangeDiscarded` event, as is one this signer never scheduled
    /// (no activation time in its one-time ledger), so an edited store cannot
    /// add a change that skips the delay. A stored activation time earlier than
    /// the one this signer recorded in its one-time ledger is refused with
    /// `RecoveryRequired`, so editing or restoring the store cannot shorten
    /// the delay; a store that lost a change only makes the next proposal
    /// wait the full delay again.
    ///
    /// Verify: `cargo test -p oic-signer --test trust_changes restart`
    pub fn with_trust_change_store(mut self, store: Arc<dyn TrustChangeStore>) -> OicResult<Self> {
        let roots = self.roots();
        let mut pending = BTreeMap::new();
        let mut events = Vec::new();
        for stored in store.load()? {
            let ScheduledTrustChange { change, outcome } = stored;
            let (kind, epoch, hash) = (change.kind(), change.epoch(), change.hash()?);
            let TrustChangeState::Scheduled { activates_at } = outcome.state else {
                return Err(OicError::new(ErrorCode::RecoveryRequired, "trust change store holds a change that is not scheduled"));
            };
            if outcome.kind != kind || outcome.epoch != epoch || outcome.hash != hash || pending.contains_key(&kind) {
                return Err(OicError::new(ErrorCode::RecoveryRequired, "trust change store entry does not match its change, or repeats a kind"));
            }
            let scheduled_here = floor_vs(self.ledger.as_ref(), &self.identity.participant_id, self.generation, &activation_floor(&change)?, activates_at.0)?.is_some();
            let discarded = matches!(
                floor_vs(self.ledger.as_ref(), &self.identity.participant_id, self.generation, &discarded_floor(&change)?, activates_at.0)?,
                Some(std::cmp::Ordering::Less | std::cmp::Ordering::Equal)
            );
            if discarded {
                events.push(SignerEvent::TrustChangeDiscarded { kind, epoch, hash, reason: "this signer discarded the stored change; propose it again to start its delay".into() });
                continue;
            }
            match self.check_trust_change(&roots, &change) {
                // Scheduling records the floor before storing the change, so
                // a change without one was never scheduled by this signer.
                Ok(_) if !scheduled_here => events.push(SignerEvent::TrustChangeDiscarded {
                    kind,
                    epoch,
                    hash,
                    reason: "this signer never scheduled the stored change; propose it again to start its delay".into(),
                }),
                Ok((_, diff)) => {
                    self.ratchet_activation(&change, activates_at)?;
                    let outcome = TrustChangeOutcome { kind, epoch, hash, diff, state: TrustChangeState::Scheduled { activates_at } };
                    pending.insert(kind, ScheduledTrustChange { change, outcome });
                }
                Err(e) => events.push(SignerEvent::TrustChangeDiscarded { kind, epoch, hash, reason: e.detail }),
            }
        }
        self.trust_store = Some(store);
        self.persist_scheduled(&pending)?;
        *self.pending_trust.lock() = pending;
        self.emit(events);
        Ok(self)
    }

    /// Ratchet the change's epoch floor, bind its hash, and swap the roots.
    fn put_in_force(&self, roots: &mut Arc<TrustRoots>, change: &TrustChange, next: TrustRoots) -> OicResult<()> {
        let label = match change.kind() {
            TrustChangeKind::AdminRoster => ROSTER_EPOCH,
            TrustChangeKind::SignerTrust => TRUST_EPOCH,
            TrustChangeKind::MaterialEnrollment => ENROLLMENT_EPOCH,
        };
        let participant = &self.identity.participant_id;
        ratchet_floor(self.ledger.as_ref(), participant, self.generation, label, change.epoch().0)?;
        bind_epoch_hash(self.ledger.as_ref(), participant, self.generation, label, change.epoch(), &change.hash()?)?;
        *roots = Arc::new(next);
        Ok(())
    }

    /// The descriptor of `key_id` this signer loaded last, if any. Use it
    /// to see which epoch the signer itself serves: it can trail the
    /// provider's when [`Signer::load_key`] failed after the provider took
    /// the share (retry `load_key` with the same descriptor to catch up).
    pub fn loaded_key(&self, key_id: &KeyId) -> Option<KeyDescriptor> {
        self.keys.lock().get(key_id).cloned()
    }

    /// Load this participant's sealed share for a key and tombstone every
    /// unconsumed one-time record of older generations for it.
    pub fn load_key(&self, descriptor: &KeyDescriptor, sealed_share: &Bytes) -> OicResult<()> {
        let id = &self.identity;
        if descriptor.institution_id != id.institution_id || descriptor.environment_id != id.environment_id {
            return Err(OicError::scope("key belongs to another institution or environment"));
        }
        if !descriptor.participants.contains(&id.participant_id) {
            return Err(OicError::scope("this signer is not a participant of the key"));
        }
        if descriptor.backend_id != self.backend.backend_id {
            return Err(OicError::unsupported(format!(
                "key backend {} is not this signer's backend {}",
                descriptor.backend_id, self.backend.backend_id
            )));
        }
        if descriptor.scheme != self.backend.scheme || descriptor.public_key.scheme != descriptor.scheme {
            return Err(OicError::unsupported("key scheme does not match the backend scheme"));
        }
        let mut distinct = descriptor.participants.clone();
        distinct.sort();
        distinct.dedup();
        if distinct.len() != descriptor.participants.len() {
            return Err(OicError::invalid_request("key participants contain duplicates"));
        }
        check_topology(&self.backend, descriptor.participants.len(), descriptor.threshold)?;
        if let Some(existing) = self.keys.lock().get(&descriptor.key_id) {
            if existing.key_epoch > descriptor.key_epoch || (existing.key_epoch == descriptor.key_epoch && existing != descriptor) {
                return Err(OicError::new(ErrorCode::Conflict, "a different or newer descriptor for this key is already loaded"));
            }
        }
        self.provider.load_share(descriptor, &id.participant_id, sealed_share)?;
        self.ledger.tombstone_generations_before(&descriptor.key_id, self.generation)?;
        self.keys.lock().insert(descriptor.key_id.clone(), descriptor.clone());
        Ok(())
    }

    /// Load the super wallet user key of `user` under the already loaded
    /// network key `network_key_id`, and return its descriptor.
    ///
    /// Use: call [`Signer::load_key`] for the network key first; register
    /// the user with the backend (FROST Ed25519:
    /// `FrostEd25519Provider::register_user`, or reload its sealed per-user
    /// state with `with_user_state`); then call this. The descriptor is
    /// `oic_crypto_provider::user_key_descriptor(network, user, X_u)` with
    /// `X_u` from [`CryptoProvider::user_address_key`], so the
    /// administrative quorum enrolls exactly what this returns, and the
    /// chain wallet's address is derived from it. From then on envelopes for
    /// `user.key_id()` verify against it (see the crate docs, "Super wallet
    /// user keys"). Refuses: a network key that is not loaded (`NotFound`)
    /// or is itself a user key (`ScopeMismatch`); a user the backend does
    /// not hold (`NotFound`, or `UnsupportedCapability` for a backend without
    /// user shares); a scheme other than the network key's (`ScopeMismatch`);
    /// a different descriptor for the same user key already loaded at the
    /// same or a newer epoch (`Conflict`), as after a rotation that changed
    /// nothing visible here is impossible, because `X_u` never changes.
    pub fn load_user_key(&self, network_key_id: &KeyId, user: &UserKeyId) -> OicResult<KeyDescriptor> {
        let network = self
            .keys
            .lock()
            .get(network_key_id)
            .cloned()
            .ok_or_else(|| OicError::new(ErrorCode::NotFound, format!("load the network key {network_key_id} before its user keys")))?;
        if user_key_network(&network).is_some() {
            return Err(OicError::scope("a user key cannot be the network key of another user key"));
        }
        let address = self.provider.user_address_key(network_key_id, user)?;
        let descriptor = user_key_descriptor(&network, user, address)?;
        let mut keys = self.keys.lock();
        if let Some(existing) = keys.get(&descriptor.key_id) {
            if existing.key_epoch > descriptor.key_epoch || (existing.key_epoch == descriptor.key_epoch && *existing != descriptor) {
                return Err(OicError::new(ErrorCode::Conflict, "a different or newer descriptor for this user key is already loaded"));
            }
        }
        keys.insert(descriptor.key_id.clone(), descriptor.clone());
        Ok(descriptor)
    }

    /// Independently verify an envelope against the referenced objects. See
    /// the crate docs for the check order.
    pub fn verify_envelope(&self, env: &AuthorizationEnvelope, m: &SigningMaterials, now: UnixSeconds) -> OicResult<VerifiedEnvelope> {
        self.verify_recorded(env, m, now).map(|(v, _)| v)
    }

    /// [`Signer::verify_envelope`], also returning the authority key used.
    fn verify_recorded(&self, env: &AuthorizationEnvelope, m: &SigningMaterials, now: UnixSeconds) -> OicResult<(VerifiedEnvelope, D1Authority)> {
        match self.verify_inner(env, m, now) {
            Ok((v, authority)) => {
                self.emit(vec![SignerEvent::EnvelopeVerified {
                    envelope_body_hash: v.envelope_body_hash,
                    session: env.body.signer_session_id.clone(),
                }]);
                Ok((v, authority))
            }
            Err(e) => {
                self.emit(vec![SignerEvent::EnvelopeRejected { code: e.code, detail: e.detail.clone() }]);
                Err(e)
            }
        }
    }

    /// Verify the envelope and start the backend protocol for its single
    /// payload. Returns the backend's first step (never a share). An envelope
    /// with several payloads for the key is refused here
    /// (`UnsupportedCapability`); open it with [`Self::open_payload_sessions`].
    pub fn open_session(&self, env: &AuthorizationEnvelope, m: &SigningMaterials, now: UnixSeconds) -> OicResult<ProtocolStep> {
        let (v, authority) = self.verify_recorded(env, m, now)?;
        v.single_payload()?;
        let mut opened = self.open_verified_sessions(&env.body, m, v, SessionAuthorization::D1(Box::new(env.authorization_state_receipt.body.clone()), Box::new(authority)))?;
        Ok(opened.remove(0).1)
    }

    /// Verify the envelope once and start one backend session per payload
    /// it carries for this key (RFC 0001 §3.3: a multi-input Bitcoin spend
    /// has one payload per input). Returns each payload session's id
    /// ([`payload_session_id`]) and first step, in payload order.
    ///
    /// Each payload session has its own one-time record, bound to its own
    /// payload, and runs like a single-payload session: [`Self::receive`],
    /// [`Self::release`] and [`Self::aggregate`] take the payload session id.
    /// All of them are bound to the one envelope: the authority's release
    /// receipt for the envelope's `signer_session_id` releases each of them,
    /// and none can be opened again. If any payload session fails to open,
    /// the ones already opened are aborted and their records burned.
    /// A super wallet user key signs one payload per operation, so a
    /// multi-payload envelope for one is refused (`UnsupportedCapability`).
    pub fn open_payload_sessions(&self, env: &AuthorizationEnvelope, m: &SigningMaterials, now: UnixSeconds) -> OicResult<Vec<(SigningSessionId, ProtocolStep)>> {
        let (v, authority) = self.verify_recorded(env, m, now)?;
        self.open_verified_sessions(&env.body, m, v, SessionAuthorization::D1(Box::new(env.authorization_state_receipt.body.clone()), Box::new(authority)))
    }

    fn open_verified_sessions(
        &self,
        b: &AuthorizationEnvelopeBody,
        m: &SigningMaterials,
        v: VerifiedEnvelope,
        authorization: SessionAuthorization,
    ) -> OicResult<Vec<(SigningSessionId, ProtocolStep)>> {
        let ids = v
            .payloads
            .iter()
            .map(|p| payload_session_id(&b.signer_session_id, p.payload_index, v.payloads.len()))
            .collect::<OicResult<Vec<_>>>()?;
        if ids.len() > 1 && user_party(b, &m.key, &v.verified)?.is_some() {
            return Err(OicError::unsupported("a super wallet user key co-signs exactly one payload per operation"));
        }
        {
            let sessions = self.sessions.lock();
            if let Some(id) = ids.iter().find(|id| sessions.contains_key(*id)) {
                return Err(OicError::new(ErrorCode::Conflict, format!("session {id} was already opened; a retry needs a fresh session")));
            }
        }
        let mut out = Vec::with_capacity(ids.len());
        for (id, payload) in ids.iter().zip(&v.payloads) {
            match self.open_verified_session(id, b, m, &v, payload, authorization.clone()) {
                Ok(step) => out.push((id.clone(), step)),
                Err(e) => {
                    for (opened, _) in &out {
                        let _ = self.abort(opened);
                    }
                    return Err(e);
                }
            }
        }
        Ok(out)
    }

    fn open_verified_session(
        &self,
        session_id: &SigningSessionId,
        b: &AuthorizationEnvelopeBody,
        m: &SigningMaterials,
        v: &VerifiedEnvelope,
        payload: &NativeSigningPayload,
        authorization: SessionAuthorization,
    ) -> OicResult<ProtocolStep> {
        let mut events = Vec::new();
        let result = (|| {
            // A user key's session runs under its network key: the one-time
            // record is allocated there and peer messages name it.
            let user = user_party(b, &m.key, &v.verified)?;
            let protocol_key = user.as_ref().map_or_else(|| b.key_id.clone(), |(network, _)| network.clone());
            let mut sessions = self.sessions.lock();
            if sessions.contains_key(session_id) {
                return Err(OicError::new(ErrorCode::Conflict, format!("session {session_id} was already opened; a retry needs a fresh session")));
            }
            let capture = CapturingLedger { inner: &*self.ledger, allocated: Mutex::new(Vec::new()) };
            let started = match &user {
                None => self.provider.start_signing_session(session_id, &b.key_id, payload, &b.participant_set, &capture, self.generation),
                Some((network, party)) => {
                    self.provider.start_user_signing_session(session_id, network, payload, &b.participant_set, party, &capture, self.generation)
                }
            };
            let allocated = capture.allocated.into_inner();
            let step = match started {
                Ok(s) => s,
                Err(e) => {
                    for r in &allocated {
                        self.burn(&r.record_id, session_id);
                    }
                    return Err(e);
                }
            };
            let record = match (self.backend.has_one_time_state, allocated.as_slice()) {
                (false, []) => None,
                (true, [r])
                    if r.session_id.as_ref() == Some(session_id)
                        && r.key_id == protocol_key
                        && r.key_epoch == b.key_epoch
                        && r.signer_generation == self.generation
                        && !r.consumed =>
                {
                    Some(r.clone())
                }
                _ => {
                    for r in &allocated {
                        self.burn(&r.record_id, session_id);
                    }
                    return Err(OicError::internal(
                        "backend did not allocate exactly one one-time record bound to this session, key, and generation",
                    ));
                }
            };
            let mut rec = SessionRecord {
                envelope_body_hash: v.envelope_body_hash,
                envelope_session: b.signer_session_id.clone(),
                authorization,
                key_id: protocol_key,
                key_epoch: b.key_epoch,
                public_key: m.key.public_key.clone(),
                payload_hash: sha256(payload.message_or_digest.as_slice()),
                payload: payload.clone(),
                participants: b.participant_set.clone(),
                record,
                released: false,
                output_produced: false,
                aborted: None,
                buffered: Vec::new(),
            };
            events.push(SignerEvent::SessionOpened {
                session: session_id.clone(),
                envelope_body_hash: v.envelope_body_hash,
                record_id: rec.record.as_ref().map(|r| r.record_id.clone()),
            });
            let out = self.gate(session_id, &mut rec, Ok(step), &mut events);
            sessions.insert(session_id.clone(), rec);
            out
        })();
        self.emit(events);
        result
    }

    /// Record a peer's current signer generation (monotonic).
    pub fn set_peer_generation(&self, participant: &ParticipantId, generation: Epoch) -> OicResult<()> {
        let mut g = self.peer_generations.lock();
        let cur = g.entry(participant.clone()).or_default();
        if generation < *cur {
            return Err(OicError::new(
                ErrorCode::Conflict,
                format!("peer generation for {participant} cannot move backwards from {cur} to {generation}"),
            ));
        }
        *cur = generation;
        Ok(())
    }

    fn check_message_scope(&self, rec: &SessionRecord, session_id: &SigningSessionId, msg: &PeerMessage) -> OicResult<()> {
        if &msg.session_id != session_id {
            return Err(OicError::scope("peer message is for a different session"));
        }
        if msg.key_id != rec.key_id || msg.key_epoch != rec.key_epoch {
            return Err(OicError::scope("peer message is for a different key or key epoch"));
        }
        if !rec.participants.contains(&msg.from) {
            return Err(OicError::scope(format!("{} is not in the session participant set", msg.from)));
        }
        if msg.to.as_ref().is_some_and(|to| *to != self.identity.participant_id) {
            return Err(OicError::scope("peer message is addressed to another participant"));
        }
        if msg.from == self.identity.participant_id {
            if msg.from_generation != self.generation {
                return Err(OicError::scope(format!(
                    "message attributed to this signer carries generation {} but this instance is generation {}",
                    msg.from_generation, self.generation
                )));
            }
        } else {
            let floor = self.peer_generations.lock().get(&msg.from).copied().unwrap_or_default();
            if msg.from_generation < floor {
                return Err(OicError::scope(format!(
                    "message from {} has stale generation {} below known generation {floor}",
                    msg.from, msg.from_generation
                )));
            }
        }
        Ok(())
    }

    /// Accept one peer/coordinator message. Pre-share rounds advance the
    /// backend; share-producing rounds are buffered until release.
    pub fn receive(&self, session_id: &SigningSessionId, msg: &PeerMessage) -> OicResult<ProtocolStep> {
        let mut events = Vec::new();
        let result = (|| {
            let mut sessions = self.sessions.lock();
            let rec = sessions.get_mut(session_id).ok_or_else(|| OicError::new(ErrorCode::NotFound, format!("unknown session {session_id}")))?;
            Self::check_live(rec)?;
            self.check_message_scope(rec, session_id, msg)?;
            if msg.round < self.backend.share_producing_round {
                let r = self.provider.advance_protocol(session_id, msg, &*self.ledger);
                return self.gate(session_id, rec, r, &mut events);
            }
            if rec.released {
                let r = self.provider.advance_protocol(session_id, msg, &*self.ledger);
                return self.gate_share_round(session_id, rec, r, &mut events);
            }
            if rec.buffered.len() >= MAX_BUFFERED_MESSAGES {
                return Err(OicError::invalid_request("too many buffered share-round messages for this session"));
            }
            rec.buffered.push(msg.clone());
            Ok(ProtocolStep::Waiting)
        })();
        self.emit(events);
        result
    }

    fn check_live(rec: &SessionRecord) -> OicResult<()> {
        if let Some(r) = &rec.aborted {
            return Err(OicError::new(ErrorCode::Conflict, format!("session aborted: {r}")));
        }
        if rec.output_produced {
            return Err(OicError::new(ErrorCode::Conflict, "session already produced its output"));
        }
        Ok(())
    }

    /// Present the authority's *Release* receipt; feeds buffered messages.
    pub fn release(&self, session_id: &SigningSessionId, release_receipt: &AuthorityReceipt, now: UnixSeconds) -> OicResult<Vec<ProtocolStep>> {
        let mut events = Vec::new();
        let result = (|| {
            let mut sessions = self.sessions.lock();
            let rec = sessions.get_mut(session_id).ok_or_else(|| OicError::new(ErrorCode::NotFound, format!("unknown session {session_id}")))?;
            Self::check_live(rec)?;
            if rec.released {
                return Err(OicError::new(ErrorCode::Conflict, "session already released"));
            }
            let SessionAuthorization::D1(reserved, authority) = &rec.authorization else {
                return Err(OicError::new(ErrorCode::SessionRejected, "D1 receipt cannot release a D2 session"));
            };
            self.check_receipt(
                release_receipt,
                authority,
                &ReceiptBinding {
                    kind: ReceiptKind::Release,
                    envelope_body_hash: rec.envelope_body_hash,
                    signer_session_id: &rec.envelope_session,
                    candidate_id: &reserved.candidate_id,
                    candidate_revision: reserved.candidate_revision,
                    reservation_id: &reserved.reservation_id,
                    reservation_version: reserved.reservation_version,
                    policy_epoch: reserved.policy_epoch,
                    // Checked against this signer's own derivation at open.
                    intent_hash: reserved.intent_hash,
                    rule_id: &reserved.rule_id,
                    claims_hash: reserved.claims_hash,
                },
                now,
                &self.roots(),
            )?;
            if release_receipt.body.freeze_epoch != reserved.freeze_epoch {
                return Err(OicError::new(ErrorCode::Frozen, "freeze epoch changed between reservation and release"));
            }
            self.release_buffered(session_id, rec, release_receipt.body.commit_sequence, &mut events)
        })();
        self.emit(events);
        result
    }

    fn release_buffered(
        &self,
        session_id: &SigningSessionId,
        rec: &mut SessionRecord,
        sequence: u64,
        events: &mut Vec<SignerEvent>,
    ) -> OicResult<Vec<ProtocolStep>> {
        rec.released = true;
        events.push(SignerEvent::Released { session: session_id.clone(), release_commit_sequence: sequence });
        let buffered = std::mem::take(&mut rec.buffered);
        let mut steps = Vec::with_capacity(buffered.len());
        for message in &buffered {
            if rec.aborted.is_some() || rec.output_produced {
                break;
            }
            let result = self.provider.advance_protocol(session_id, message, &*self.ledger);
            steps.push(self.gate_share_round(session_id, rec, result, events)?);
        }
        Ok(steps)
    }

    /// Share-round advance: any backend error leaves the one-time state in an
    /// uncertain position, so the session is aborted.
    fn gate_share_round(
        &self,
        session_id: &SigningSessionId,
        rec: &mut SessionRecord,
        r: OicResult<ProtocolStep>,
        events: &mut Vec<SignerEvent>,
    ) -> OicResult<ProtocolStep> {
        if let Err(e) = &r {
            self.abort_record(session_id, rec, format!("backend error in share round: {}", e.detail), events);
        }
        self.gate(session_id, rec, r, events)
    }

    /// Output gate: a share or signature leaves only if the session is
    /// released and its one-time record is durably consumed for this payload.
    fn gate(
        &self,
        session_id: &SigningSessionId,
        rec: &mut SessionRecord,
        r: OicResult<ProtocolStep>,
        events: &mut Vec<SignerEvent>,
    ) -> OicResult<ProtocolStep> {
        let step = r?;
        match &step {
            ProtocolStep::Share(_) | ProtocolStep::Complete(_) => {
                if !rec.released {
                    self.abort_record(session_id, rec, "backend produced output before release".into(), events);
                    return Err(OicError::internal("backend produced a share before the release receipt; session aborted"));
                }
                if let Some(record) = &rec.record {
                    let current = self.ledger.get(&record.record_id);
                    let ok = matches!(&current, Ok(Some(r)) if r.consumed && r.bound_message_hash == Some(rec.payload_hash));
                    if !ok {
                        self.abort_record(session_id, rec, "one-time record not consumed for this payload".into(), events);
                        return Err(OicError::internal(
                            "backend output without a durably consumed one-time record; session aborted, output withheld",
                        ));
                    }
                }
                rec.output_produced = true;
                events.push(SignerEvent::ShareProduced { session: session_id.clone(), record_id: rec.record.as_ref().map(|r| r.record_id.clone()) });
                Ok(step)
            }
            ProtocolStep::Aborted(reason) => {
                self.abort_record(session_id, rec, format!("backend aborted: {reason}"), events);
                Ok(step)
            }
            ProtocolStep::Send(_) | ProtocolStep::Waiting => Ok(step),
        }
    }

    fn burn(&self, record_id: &str, session_id: &SigningSessionId) {
        // Best effort: an already consumed or tombstoned record cannot be used
        // by the backend either; a failing ledger is reported by the caller.
        if let Ok(h) = abort_sentinel(session_id) {
            let _ = self.ledger.consume(record_id, h);
        }
    }

    fn abort_record(&self, session_id: &SigningSessionId, rec: &mut SessionRecord, reason: String, events: &mut Vec<SignerEvent>) {
        if rec.aborted.is_some() {
            return;
        }
        if let Some(r) = &rec.record {
            if !rec.output_produced {
                self.burn(&r.record_id, session_id);
            }
        }
        rec.buffered.clear();
        rec.aborted = Some(reason.clone());
        events.push(SignerEvent::Aborted { session: session_id.clone(), reason });
    }

    /// Aggregate shares (public operation) and verify the result natively
    /// against the key's public key and the session payload.
    pub fn aggregate(&self, session_id: &SigningSessionId, shares: &[(ParticipantId, Bytes)]) -> OicResult<SignatureBytes> {
        let (public_key, payload) = {
            let sessions = self.sessions.lock();
            let rec = sessions.get(session_id).ok_or_else(|| OicError::new(ErrorCode::NotFound, format!("unknown session {session_id}")))?;
            if let Some(r) = &rec.aborted {
                return Err(OicError::new(ErrorCode::Conflict, format!("session aborted: {r}")));
            }
            if !rec.released {
                return Err(OicError::new(ErrorCode::Conflict, "session not released"));
            }
            for (p, _) in shares {
                if !rec.participants.contains(p) {
                    return Err(OicError::scope(format!("share from {p}, who is not in the session participant set")));
                }
            }
            (rec.public_key.clone(), rec.payload.clone())
        };
        let sig = self.provider.aggregate(session_id, shares)?;
        if sig.scheme != payload.scheme_id {
            return Err(OicError::invalid_signature("aggregated signature scheme differs from the payload scheme"));
        }
        self.provider.verify_result(&public_key, &payload, &sig)?;
        Ok(sig)
    }

    /// Abort a session: it never produces output afterwards and its one-time
    /// record is burned. Given an envelope's `signer_session_id`, it also
    /// aborts every payload session opened for that envelope
    /// ([`Self::open_payload_sessions`]). Idempotent.
    pub fn abort(&self, session_id: &SigningSessionId) -> OicResult<()> {
        let mut events = Vec::new();
        {
            let mut sessions = self.sessions.lock();
            let mut found = false;
            for (id, rec) in sessions.iter_mut().filter(|(id, rec)| *id == session_id || rec.envelope_session == *session_id) {
                found = true;
                self.abort_record(id, rec, "aborted by caller".into(), &mut events);
            }
            if !found {
                return Err(OicError::new(ErrorCode::NotFound, format!("unknown session {session_id}")));
            }
        }
        self.emit(events);
        Ok(())
    }
}
