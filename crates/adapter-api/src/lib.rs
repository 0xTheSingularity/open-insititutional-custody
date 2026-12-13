//! # oic-adapter-api
//!
//! The shared core standardises authorization and lifecycle, not transaction
//! semantics (RFC 0001 §8). Each adapter ships a capability manifest and
//! pinned verification code and implements this interface:
//!
//! ```text
//! identify_network(profile, evidence) -> VerifiedNetworkContext
//! build_candidate(intent, resources, evidence) -> NativeCandidate
//! decode_candidate(candidate, evidence) -> DecodedOperation
//! verify_candidate(candidate, intent_or_grant, evidence) -> VerifiedOperation
//! resource_requirements(verified_operation) -> ResourceClaims
//! signing_payloads(verified_operation) -> NativeSigningPayload[]
//! assemble_signed_transaction(candidate, signatures) -> SignedTransaction
//! verify_signed_transaction(signed_transaction, candidate) -> VerifiedSignedTransaction
//! observe(transaction_id, chain_evidence) -> LifecycleObservation
//! prove_invalidation(operation_family, chain_evidence) -> InvalidationEvidence | Unknown
//! ```
//!
//! That list is the RFC's abstract form. The Rust form is [`ChainAdapter`]:
//! inputs arrive as [`BuildContext`] and [`VerifyContext`], `observe` returns
//! a `ChainObservation`, `prove_invalidation` takes the family's candidates,
//! and the trait adds `manifest`, `build_fee_replacement`,
//! `validity_constraints` and `derive_address`.
//!
//! `decode_candidate`, `verify_candidate`, `signing_payloads` and
//! `verify_signed_transaction` are the signer-local functions; they must be
//! pure over their inputs. Building and simulation may run anywhere.
//!
//! ## How to use it
//!
//! - To add a chain, implement [`ChainAdapter`] in a new `oic-adapter-<chain>`
//!   crate, call [`check_evidence_scope`] before trusting any
//!   [`EvidenceBundle`], and self-check built candidates with your own
//!   `verify_candidate`. The existing adapters (`crates/adapter-evm`,
//!   `-solana`, `-bitcoin`, `-cosmos`, `-sui`, `-aptos`, `-xrpl`) are the
//!   worked examples; each has `tests/adapter.rs` for the contract and
//!   `tests/differential.rs` against an independent implementation.
//! - To drive an adapter, enrol a [`ChainProfile`], build with
//!   [`ChainAdapter::build_candidate`], verify and sign on each signer, then
//!   assemble, broadcast and observe. `crates/chain-simulator/tests` runs this
//!   whole path against simulated chains.
//! - To check what an approver saw, recompute [`decoded_operation_hash`] and
//!   [`evidence_hash`] and compare them with the envelope, as
//!   `apps/independent-approval-client` does.
//!
//! Every refusal is an `OicError`; no adapter call performs I/O.

use oic_domain_types::*;
use serde::{Deserialize, Serialize};

mod attestation;
pub use attestation::{evidence_attestation_hash, verify_evidence_attestations, AttestedSources, EvidenceSigner};

/// Enrolled network profile. Its canonical hash is bound into the envelope as
/// `chain_profile_hash`, so a silently changed chain ID or genesis fails closed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainProfile {
    /// Registry id of this profile; evidence bundles and intents name it, and
    /// `check_evidence_scope` refuses evidence for another profile.
    pub chain_profile_id: ChainProfileId,
    /// Adapter that interprets this profile, such as `"evm"`; it must equal the
    /// adapter's `ADAPTER_ID` or the adapter refuses the profile.
    pub adapter_id: AdapterId,
    /// Network this profile enrolls; registered assets and destinations must name
    /// the same network.
    pub network_id: NetworkId,
    /// EVM chain id, Solana genesis hash, etc., in adapter-defined canonical form.
    pub network_binding: Bytes,
    /// Human-readable name for consoles and approval screens; not checked.
    pub display_name: String,
    /// Accepted transaction/message versions, adapter-defined strings.
    pub accepted_versions: Vec<String>,
    /// Finality commitment this profile accepts for releasing obligations.
    pub finality_commitment: String,
    /// Confirmations required for `Included -> Finalized` where applicable.
    pub finality_depth: u64,
    /// Largest `max_staleness_seconds` an evidence bundle may declare for this
    /// profile; wider windows fail `check_evidence_scope` with `StaleEvidence`.
    pub max_evidence_age_seconds: u64,
    /// Evidence trust levels this profile accepts; any other level fails
    /// `check_evidence_scope` with `StaleEvidence`.
    pub accepted_trust_levels: Vec<EvidenceTrustLevel>,
    /// Evidence sources whose attestations this profile trusts. Every
    /// accepted level except `DevelopmentSimulator` needs at least one: a
    /// bundle's declared level must be supported by valid attestations from
    /// these sources (see [`check_evidence_scope`]). Omitted from the
    /// encoding when empty, so profiles without sources keep their hash.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_sources: Vec<EnrolledEvidenceSource>,
}

impl ChainProfile {
    /// Canonical domain-separated hash of this profile, as committed into the
    /// envelope's `chain_profile_hash` and returned in
    /// [`VerifiedNetworkContext::chain_profile_hash`].
    ///
    /// Call it after enrollment and compare it to the committed value; any field
    /// change (a new chain id, finality depth or trust level) changes the hash, so
    /// an envelope built under the old profile no longer matches. Errors only if
    /// canonical encoding fails.
    pub fn hash(&self) -> OicResult<Hash32> {
        oic_canonical_encoding::domain_hash(domains::CHAIN_PROFILE, self)
    }
}

/// Capability manifest published with every adapter release.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterManifest {
    /// Adapter identifier, the crate's `ADAPTER_ID` (for example `"evm"`).
    pub adapter_id: AdapterId,
    /// Crate version of the adapter that produced this manifest.
    pub adapter_version: String,
    /// SHA-256 of the adapter's `VERIFIER_BUILD_ID`; candidates and verified
    /// operations carry it so a signer can tell which pinned verifier decided.
    pub verifier_build_hash: Hash32,
    /// Signature schemes the adapter accepts for its keys; keys with other schemes
    /// are refused.
    pub signing_schemes: Vec<SchemeId>,
    /// Transaction or message versions a profile may enable in
    /// `ChainProfile::accepted_versions`.
    pub accepted_transaction_versions: Vec<String>,
    /// Operations the adapter can build and verify; anything else fails with
    /// `UnsupportedCapability`.
    pub supported_operations: Vec<String>,
    /// Asset kinds and standards the adapter can move.
    pub supported_asset_standards: Vec<String>,
    /// How a signed transaction is bound to one network and used once.
    pub replay_protection: String,
    /// Whether and how a signed transaction stops being valid on chain.
    pub expiry_behavior: String,
    /// Native resources (nonce, sequence, UTXO, object version) the authority
    /// reserves for a candidate.
    pub resource_lock_rules: String,
    /// How the adapter computes the worst-case native fee checked against the
    /// intent's fee limit.
    pub fee_accounting: String,
    /// When a later candidate may replace an issued one without risking a second
    /// payment.
    pub replacement_rules: String,
    /// Parties outside the custody quorum that can affect the wallet or asset,
    /// and how the adapter treats each.
    pub known_external_authorities: Vec<String>,
    /// Test vectors and differential checks the verifier is held to.
    pub conformance_vector_set: String,
}

/// Result of [`ChainAdapter::identify_network`]: the profile and network the
/// evidence was checked against, and the chain state it describes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedNetworkContext {
    /// Profile the evidence was checked against.
    pub chain_profile_id: ChainProfileId,
    /// [`ChainProfile::hash`] of that profile.
    pub chain_profile_hash: Hash32,
    /// Network the evidence names.
    pub network_id: NetworkId,
    /// Chain state (height, hash, commitment) the evidence was read at.
    pub state: StateReference,
}

/// What the builder knows when constructing a candidate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildContext {
    /// Approved-for-building intent; the builder refuses it if its wallet,
    /// profile, asset or destination differ from the registry objects below.
    pub intent: Intent,
    /// Registered chain wallet that sends.
    pub wallet: ChainWallet,
    /// Key descriptor of the wallet's signing key; the adapter derives the sender
    /// address from it.
    pub key: KeyDescriptor,
    /// Registered asset the intent moves.
    pub asset: Asset,
    /// Registered destination the intent pays.
    pub destination: CounterpartyDestination,
    /// Enrolled chain profile to build for.
    pub profile: ChainProfile,
    /// Chain evidence (nonces, balances, fees, objects) the candidate is built
    /// from; its hash becomes the candidate's `evidence_bundle_hash`.
    pub evidence: EvidenceBundle,
    /// Id given to the new candidate.
    pub candidate_id: CandidateId,
    /// Revision number of the new candidate within its operation family.
    pub candidate_revision: u32,
    /// Operation family the candidate belongs to; candidates of one family are
    /// alternatives, never additional payments.
    pub operation_family_id: OperationFamilyId,
    /// Build time; used as `now` when checking evidence staleness.
    pub built_at: UnixSeconds,
}

/// What the signer-local verifier is given. The adapter must not need
/// anything else to decide; absence fails closed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyContext<'a> {
    /// Enrolled chain profile.
    pub profile: &'a ChainProfile,
    /// Registered sending wallet.
    pub wallet: &'a ChainWallet,
    /// Registered signing key of the wallet.
    pub key: &'a KeyDescriptor,
    /// Registered asset the authorization names.
    pub asset: &'a Asset,
    /// Registered destination the authorization names.
    pub destination: &'a CounterpartyDestination,
    /// Chain evidence the candidate's hash commits to.
    pub evidence: &'a EvidenceBundle,
}

/// Exact-candidate or bounded-template authorization target used in `verify_candidate`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthorizationTarget<'a> {
    /// Verify against one exact intent: amount, asset, destination and fee limit
    /// must match it.
    Intent(&'a Intent),
    /// Verify against a bounded transfer template: only the fields the template
    /// declares fillable may differ from the evidence-determined build.
    Template(&'a BoundedTransferTemplate),
    /// Verify a fee-only cancellation of this intent's pending operation
    /// (RFC 0001 §9.4, §12.2): the candidate must decode to
    /// [`DecodedOperation::Cancellation`] from the intent's wallet, move no
    /// asset and no native value, touch no other account, and pay at most
    /// the intent's `max_network_fee_base_units`. Its claims carry the
    /// native resource it consumes, no asset outflow, and its worst-case
    /// fee. Choose it when [`ChainAdapter::decode_candidate`] returns a
    /// cancellation; a transfer target refuses a cancellation and this
    /// target refuses a transfer. Adapters without cancellation refuse it
    /// with `UnsupportedCapability`.
    Cancellation(&'a Intent),
}

/// A fully signed native transaction, ready to broadcast.
///
/// Produced by [`ChainAdapter::assemble_signed_transaction`] and checked by
/// [`ChainAdapter::verify_signed_transaction`]; `chain_tx_id` is what
/// [`ChainAdapter::observe`] later looks up.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedTransaction {
    /// Candidate the signatures were made for.
    pub candidate_id: CandidateId,
    /// Revision of that candidate.
    pub candidate_revision: u32,
    /// Native wire bytes to broadcast.
    pub signed_bytes: Bytes,
    /// Chain transaction id the network will report, computed from `signed_bytes`.
    pub chain_tx_id: ChainTxId,
}

/// Output of [`ChainAdapter::verify_signed_transaction`]: the signed
/// transaction plus the signers proven from its signatures.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedSignedTransaction {
    /// The transaction that was checked.
    pub signed: SignedTransaction,
    /// Signer address/public key recovered or verified from the signature(s).
    pub verified_signers: Vec<Bytes>,
}

/// Answer of [`ChainAdapter::prove_invalidation`].
///
/// Only `Definitive` lets the authority release an operation family's
/// reserved resources for a fresh candidate; `Unknown` keeps them reserved.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum InvalidationEvidence {
    /// Chain evidence at `state` proves no candidate of the family can ever
    /// execute; `reason` says why (for example a consumed nonce or a passed
    /// expiry).
    Definitive { reason: String, state: StateReference },
    /// The evidence does not prove invalidation (missing items, not final yet, or
    /// a family member executed). Treat the family as possibly issued.
    Unknown,
}

/// Chain adapter. Implementations must be deterministic and must never
/// perform I/O; all chain state arrives through `EvidenceBundle`.
///
/// How to use it: pick the adapter for the profile's `adapter_id`, have the
/// builder call [`Self::build_candidate`], and have each signer call
/// [`Self::verify_candidate`] on the exact bytes before signing the payloads
/// from [`Self::signing_payloads`]. After signing, call
/// [`Self::assemble_signed_transaction`] (which re-runs
/// [`Self::verify_signed_transaction`]), broadcast, then feed fresh evidence to
/// [`Self::observe`] and, for a stuck family, [`Self::prove_invalidation`].
///
/// Refusals use `OicError` codes: `ScopeMismatch` when profile, wallet, asset,
/// destination or evidence disagree; `StaleEvidence` when required evidence is
/// missing or too old; `UnverifiableTransaction` when bytes do not decode
/// strictly or do not match the authorization; `BudgetExceeded` when the
/// worst-case fee exceeds the limit; `UnsupportedCapability` for anything the
/// manifest does not list. Each adapter's `tests/adapter.rs` shows the full
/// path; `crates/chain-simulator/tests` runs it against simulated chains.
pub trait ChainAdapter: Send + Sync {
    /// Capability manifest of this adapter release; see [`AdapterManifest`].
    fn manifest(&self) -> AdapterManifest;

    /// Check that `evidence` describes the network `profile` enrolls and return
    /// the [`VerifiedNetworkContext`].
    ///
    /// Refuses with `ScopeMismatch` when the profile is not this adapter's or the
    /// evidence's network binding (chain id, genesis hash) differs, and with
    /// `StaleEvidence` when [`check_evidence_scope`] fails.
    fn identify_network(&self, profile: &ChainProfile, evidence: &EvidenceBundle) -> OicResult<VerifiedNetworkContext>;

    /// Build the native unsigned transaction for `ctx.intent` from the evidence,
    /// and return it as a candidate.
    ///
    /// The builder runs anywhere, but its output is not trusted: every adapter
    /// self-checks the result with [`Self::verify_candidate`] before returning it,
    /// and signers verify it again. Refuses with the same codes as
    /// `verify_candidate`, plus `BudgetExceeded` when the worst-case fee exceeds
    /// the intent's `max_network_fee_base_units`.
    fn build_candidate(&self, ctx: &BuildContext) -> OicResult<Candidate>;

    /// Build a replacement for `replaced` that pays a higher network fee and
    /// can only execute instead of it, never in addition (RFC 0001 §9.4,
    /// "any gas bump ... is a new candidate with its own exact payload").
    ///
    /// How to use: give `ctx` the same intent, registry objects, and
    /// operation family as `replaced`, fresh evidence, a new `candidate_id`,
    /// and a `candidate_revision` above `replaced.candidate_revision`; then
    /// put the result through the normal verify, approve, reserve, release
    /// path like any other candidate (`oic_service_builder::build_replacement`
    /// does the builder half). The authority releases it only if it claims
    /// the same native resource as every possibly issued sibling, so it
    /// cannot become a second payment.
    ///
    /// Adapters whose chain has no same-resource replacement keep this
    /// default, which returns `UnsupportedCapability`; for them a later
    /// candidate is an ordinary [`Self::build_candidate`] that the authority
    /// releases only after the earlier one is definitively invalidated. The
    /// EVM adapter implements it (same sender and nonce, both fee fields
    /// bumped to at least 110%; see `fee_replacement_*` in
    /// `crates/adapter-evm/tests`), and so does the Bitcoin adapter (BIP-125
    /// over exactly the same input set, higher fee and fee rate; see
    /// `fee_bump_*` in `crates/adapter-bitcoin/tests`).
    fn build_fee_replacement(&self, ctx: &BuildContext, replaced: &Candidate) -> OicResult<Candidate> {
        let _ = (ctx, replaced);
        Err(OicError::unsupported(format!(
            "adapter {} has no same-resource fee replacement; build a fresh candidate once the earlier one is definitively invalidated",
            self.manifest().adapter_id
        )))
    }

    /// Build a fee-only cancellation of `replaced`, a possibly issued
    /// candidate of the same intent and operation family (RFC 0001 §9.4,
    /// §12.2): a transaction that consumes the same native resource, moves
    /// nothing, and pays a fee high enough to displace `replaced` from the
    /// mempool, within the intent's maximum network fee.
    ///
    /// How to use: fill `ctx` as for [`Self::build_fee_replacement`] (same
    /// intent and family, fresh evidence, a new `candidate_id` and a higher
    /// `candidate_revision`), then put the result through verify (with
    /// [`AuthorizationTarget::Cancellation`]), fresh exact approval, reserve
    /// and release like any candidate (`oic_service_builder::build_cancellation`
    /// does the builder half). Because it spends the same resource, the
    /// authority releases it beside the possibly issued siblings, and once
    /// it executes none of them can.
    ///
    /// The default returns `UnsupportedCapability`. The EVM adapter
    /// implements it as a zero-value, empty-calldata transaction from the
    /// wallet to itself at the replaced nonce (gas limit 21,000, both fee
    /// fields at least 110% of the replaced ones; L1 and OP Stack fee
    /// models only). See `cancellation_*` in `crates/adapter-evm/tests`. The
    /// Bitcoin adapter implements it as a BIP-125 replacement over exactly
    /// the replaced inputs with one output paying the wallet's own script
    /// (see `cancellation_*` in `crates/adapter-bitcoin/tests`).
    fn build_cancellation(&self, ctx: &BuildContext, replaced: &Candidate) -> OicResult<Candidate> {
        let _ = (ctx, replaced);
        Err(OicError::unsupported(format!(
            "adapter {} has no on-chain cancellation; the signed transaction stays valid until chain evidence resolves it",
            self.manifest().adapter_id
        )))
    }

    /// Strictly decode a candidate's native bytes into the
    /// [`DecodedOperation`] shown to approvers, without checking it against an
    /// authorization.
    ///
    /// Signer-local and pure. Refuses non-canonical or unsupported bytes with
    /// `UnverifiableTransaction` or `UnsupportedCapability`. Use
    /// [`Self::verify_candidate`] before signing; decoding alone authorizes
    /// nothing.
    fn decode_candidate(&self, candidate: &Candidate, ctx: &VerifyContext<'_>) -> OicResult<DecodedOperation>;

    /// Decide whether `candidate` is exactly what `target` authorizes, using only
    /// `ctx`; returns the [`VerifiedOperation`] (decoded operation, signing
    /// payloads it derived itself, resource claims) on success.
    ///
    /// Signer-local and pure: run it on the signer before signing. It refuses
    /// when the payloads in the candidate differ from those derived from its
    /// bytes, when the decoded asset, recipient, amount or fee differ from the
    /// target, when required evidence (nonce, balance, fee, code, objects) is
    /// missing or stale, and when the native resource is already consumed.
    fn verify_candidate(
        &self,
        candidate: &Candidate,
        target: &AuthorizationTarget<'_>,
        ctx: &VerifyContext<'_>,
    ) -> OicResult<VerifiedOperation>;

    /// Native resources, outflows and fees the authority must reserve for
    /// `verified`. The default returns `verified.claims` unchanged.
    fn resource_requirements(&self, verified: &VerifiedOperation) -> OicResult<ResourceClaims> {
        Ok(verified.claims.clone())
    }

    /// Derive the exact payloads `key` must sign for `native_unsigned_bytes`.
    ///
    /// Signer-local and pure: signers call this on the approved bytes instead of
    /// trusting the candidate's own payload list. Refuses keys with another scheme
    /// and bytes that do not decode strictly.
    fn signing_payloads(&self, native_unsigned_bytes: &Bytes, key: &KeyDescriptor) -> OicResult<Vec<NativeSigningPayload>>;

    /// Attach `signatures` (one per payload, in payload order) to `candidate` and
    /// return the broadcastable [`SignedTransaction`].
    ///
    /// Refuses with `InvalidSignature` for a wrong count, scheme, length or
    /// non-canonical signature, then runs [`Self::verify_signed_transaction`] on
    /// the result so a signature by the wrong key never leaves this call.
    fn assemble_signed_transaction(
        &self,
        candidate: &Candidate,
        key: &KeyDescriptor,
        signatures: &[SignatureBytes],
    ) -> OicResult<SignedTransaction>;

    /// Check that `signed` is `candidate` signed by `key`: it re-encodes to the
    /// candidate's unsigned bytes, its `chain_tx_id` is derived from its bytes,
    /// and every signature verifies against the registered key.
    ///
    /// Signer-local and pure. Refuses with `ScopeMismatch` for another candidate
    /// or revision, `UnverifiableTransaction` for changed or non-canonical bytes,
    /// and `InvalidSignature` for a wrong signer.
    fn verify_signed_transaction(
        &self,
        signed: &SignedTransaction,
        candidate: &Candidate,
        key: &KeyDescriptor,
    ) -> OicResult<VerifiedSignedTransaction>;

    /// Map evidence about `tx_id` to a lifecycle observation (`Submitted`,
    /// `Included`, `Finalized`, ...).
    ///
    /// Finality comes only from evidence taken at the profile's
    /// `finality_commitment`; other evidence reports inclusion at most. Refuses
    /// with `StaleEvidence` when the transaction's evidence item is missing or
    /// inconsistent with the evidence state.
    fn observe(&self, tx_id: &ChainTxId, profile: &ChainProfile, evidence: &EvidenceBundle) -> OicResult<ChainObservation>;

    /// Decide from chain evidence whether no candidate of `family` can ever
    /// execute.
    ///
    /// Pass every candidate of the family that may have been issued. Returns
    /// [`InvalidationEvidence::Definitive`] only when the evidence, at the
    /// profile's finality commitment, accounts for all of them (for example their
    /// nonce or sequence consumed by another transaction, or their expiry passed);
    /// otherwise `Unknown`. Refuses candidates from another family or profile with
    /// `InvalidRequest` or `ScopeMismatch`.
    fn prove_invalidation(
        &self,
        family: &OperationFamilyId,
        candidates: &[Candidate],
        profile: &ChainProfile,
        evidence: &EvidenceBundle,
    ) -> OicResult<InvalidationEvidence>;

    /// Chain-validity constraints to commit into the envelope for this candidate.
    ///
    ///
    /// Returns the expiry height (if the chain has one) and the adapter's
    /// replacement rule; approval clients compare it to the envelope's
    /// `expected_chain_validity_constraints`.
    fn validity_constraints(&self, candidate: &Candidate, evidence: &EvidenceBundle) -> OicResult<ChainValidityConstraints>;

    /// Derive the chain address for a public key under this adapter.
    ///
    ///
    /// Returns `(raw address bytes, display string)`, for example an EVM 20-byte
    /// address and its EIP-55 form. Use it at wallet provisioning; refuses keys
    /// with a scheme the adapter does not sign with.
    fn derive_address(&self, key: &PublicKey) -> OicResult<(Bytes, String)>;
}

/// Common evidence checks every adapter performs before trusting a bundle.
///
///
/// Checks, in order: the bundle names the profile's `chain_profile_id`
/// (`ScopeMismatch`) and `network_id` (`ScopeMismatch`); its trust level is
/// one the profile accepts (`StaleEvidence`); its attestations verify and
/// support that level ([`verify_evidence_attestations`]); its declared
/// staleness window is within `max_evidence_age_seconds`, and, when `now` is
/// given, it is not older than that window (both `StaleEvidence`).
///
/// Pass `Some(now)` when building or approving at a known time; signer-local
/// verification passes `None` because it has no clock.
pub fn check_evidence_scope(profile: &ChainProfile, evidence: &EvidenceBundle, now: Option<UnixSeconds>) -> OicResult<()> {
    if evidence.chain_profile_id != profile.chain_profile_id {
        return Err(OicError::scope("evidence chain_profile_id does not match profile"));
    }
    if evidence.network_id != profile.network_id {
        return Err(OicError::scope("evidence network_id does not match profile"));
    }
    if !profile.accepted_trust_levels.contains(&evidence.trust_level) {
        return Err(OicError::stale_evidence(format!("evidence trust level {:?} not accepted by profile", evidence.trust_level)));
    }
    let attested = verify_evidence_attestations(profile, evidence)?;
    if !attested.supports(evidence.trust_level) {
        return Err(OicError::stale_evidence(format!(
            "evidence declares trust level {:?}, which its attestations from enrolled sources do not support",
            evidence.trust_level
        )));
    }
    if evidence.max_staleness_seconds > profile.max_evidence_age_seconds {
        return Err(OicError::stale_evidence("evidence declares a staleness window wider than the profile permits"));
    }
    if let Some(now) = now {
        if now.0 > evidence.observed_at.0.saturating_add(evidence.max_staleness_seconds) {
            return Err(OicError::stale_evidence("evidence is older than its permitted staleness"));
        }
    }
    Ok(())
}

/// Hash of a decoded operation for the envelope.
///
///
/// Equals `VerifiedOperation::decoded_operation_hash`; approval clients
/// recompute it from their own decode and compare it to the envelope.
pub fn decoded_operation_hash(op: &DecodedOperation) -> OicResult<Hash32> {
    oic_canonical_encoding::domain_hash(domains::DECODED_OPERATION, op)
}

/// Hash of an evidence bundle for the envelope.
///
///
/// Equals the candidate's `evidence_bundle_hash`; recompute it to check that a
/// candidate was built from the bundle you hold.
pub fn evidence_hash(ev: &EvidenceBundle) -> OicResult<Hash32> {
    oic_canonical_encoding::domain_hash(domains::EVIDENCE, ev)
}
