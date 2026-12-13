//! # oic-service-builder
//!
//! The builder of RFC 0001 §1.1: it constructs candidates with a chain
//! profile's pinned adapter, verifies them, and explains what policy
//! requires. It has **no authority to determine what is approved**: the
//! decision it computes is a preview that the authorization-state authority
//! re-checks (§5.4) and every signer recomputes from the objects (I1–I3).
//! Everything here is pure and deterministic; chain state enters only
//! through an [`EvidenceSource`].
//!
//! * [`build`] checks that the intent, vault, wallet, key, asset,
//!   destination, profile, and policy reference each other consistently
//!   (`ScopeMismatch` otherwise, before the adapter runs), builds the
//!   candidate, re-verifies it from its bytes against the intent (and, in
//!   bounded mode, against the [`BoundedTransferTemplate`] derived from the
//!   intent exactly as the independent approval client derives it), and
//!   returns the [`ApprovalPackage`] every approver and signer receives.
//! * [`evaluate`] verifies grant signatures against the enrolled approver
//!   roster and runs the pinned policy kernel.
//! * [`required_approvals`] names the matched rule's approval requirement.
//! * [`envelope_body`] produces the [`AuthorizationEnvelopeBody`] (RFC 0001
//!   §3.3) for a built candidate, field for field what signers verify.
//! * [`signing_materials`] converts the package into the signer's input.
//!
//! How to use it: get an [`EvidenceBundle`] from an [`EvidenceSource`], fill
//! [`BuildInputs`] from the registry objects the intent names, call [`build`]
//! with the profile's pinned adapter, send `built.package` to approvers, then
//! [`evaluate`] the grants they return. [`build_replacement`] does the same for
//! a higher-fee revision, and [`build_cancellation`] for a fee-only
//! cancellation of a signed candidate. `tests/builder.rs` shows the whole path on EVM and
//! Solana, `tests/bitcoin_xrpl.rs` on Bitcoin and XRPL, and
//! `tests/cosmos_move.rs` on Cosmos, Sui and Aptos.

mod evidence;

pub use evidence::*;

use oic_adapter_api::{decoded_operation_hash, evidence_hash, AuthorizationTarget, BuildContext, ChainAdapter, ChainProfile, VerifyContext};
use oic_approval_verifier::{fillable_fields_for, verify_grants, ApproverCredential};
use oic_authorization_state::{family_id_for, reservation_id_for};
use oic_domain_types::*;
use oic_policy_kernel::{
    asset_hash, chain_wallet_hash, destination_hash, intent_hash, key_descriptor_hash, match_rule,
    policy_hash, preview_hash, vault_hash, Decision, ExposureView, PolicyInput,
};
use oic_signer::{public_key_hash, SigningMaterials};
use serde::{Deserialize, Serialize};

/// Everything the builder needs for one candidate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
///
/// Every object must be the one the intent names, in the intent's
/// institution, environment and network; [`build`] refuses any mismatch with
/// `ScopeMismatch` before the adapter runs
/// (`tests/builder.rs::inconsistent_references_are_scope_mismatch_before_the_adapter_runs`).
pub struct BuildInputs {
    /// The intent being fulfilled (exact or bounded mode).
    pub intent: Intent,
    /// The intent's vault; its `policy_id` must be `policy`'s.
    pub vault: Vault,
    /// The intent's chain wallet: active, in the vault, on `profile`.
    pub wallet: ChainWallet,
    /// The wallet's key at the wallet's key epoch, enrolled for the network.
    pub key: KeyDescriptor,
    /// The registry asset the intent transfers.
    pub asset: Asset,
    /// The registry destination at the version the intent names.
    pub destination: CounterpartyDestination,
    /// The chain profile the intent names; its adapter must be the one passed
    /// to [`build`].
    pub profile: ChainProfile,
    /// The vault's policy bundle; approvals are evaluated under it.
    pub policy: PolicyBundle,
    /// Chain state for this transfer, from an [`EvidenceSource`].
    pub evidence: EvidenceBundle,
    /// Id for the new candidate.
    pub candidate_id: CandidateId,
    /// Revision within the operation family (1 for a first build).
    pub candidate_revision: u32,
    /// Must equal `family_id_for(&intent.intent_id)`.
    pub operation_family_id: OperationFamilyId,
    /// Build time recorded on the candidate.
    pub built_at: UnixSeconds,
}

/// A candidate built and re-verified from its own bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuiltCandidate {
    /// The adapter-built candidate (unsigned native bytes and metadata).
    pub candidate: Candidate,
    /// Verification against the approval target: the intent in exact mode,
    /// the bounded template in bounded mode (what signers re-derive).
    pub verified: VerifiedOperation,
    /// The adapter's decoding of the candidate bytes.
    pub decoded: DecodedOperation,
    /// `preview_hash(candidate_id, revision, decoded_operation_hash, evidence_bundle_hash)`.
    pub preview_hash: Hash32,
    /// The bounded template approvers sign in `BoundedDirectTransfer` mode.
    pub template: Option<BoundedTransferTemplate>,
    /// What every approver and signer receives; see [`signing_materials`].
    pub package: ApprovalPackage,
}

/// Result of [`evaluate`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evaluation {
    /// The policy kernel's decision: `Allow`, `RequireApprovals` or `Deny`.
    /// A preview only; the authority re-evaluates at reservation.
    pub decision: Decision,
    /// Distinct approver credentials whose grant signatures verified.
    pub approvers: Vec<CredentialId>,
    /// The rule the decision names (`None` for `Deny`).
    pub matched_rule: Option<PolicyRule>,
}

fn ensure(cond: bool, detail: &str) -> OicResult<()> {
    if cond {
        Ok(())
    } else {
        Err(OicError::scope(detail.to_string()))
    }
}

/// Cross-reference checks between the build inputs. Every object must
/// belong to the intent's institution, environment, vault, wallet, key, and
/// network, and the profile must belong to the adapter that will build.
fn check_scope(adapter: &dyn ChainAdapter, i: &BuildInputs) -> OicResult<()> {
    let it = &i.intent;
    let net = &i.profile.network_id;
    let IntentOperation::AssetTransfer { asset_id, destination_id, destination_version, .. } = &it.operation;
    ensure(i.profile.adapter_id == adapter.manifest().adapter_id, "chain profile belongs to a different adapter")?;
    ensure(it.chain_profile_id == i.profile.chain_profile_id, "intent names a different chain profile")?;
    ensure(i.vault.vault_id == it.vault_id, "vault is not the intent's vault")?;
    ensure(i.vault.institution_id == it.institution_id && i.vault.environment_id == it.environment_id, "vault belongs to another institution or environment")?;
    ensure(i.vault.policy_id == i.policy.policy_id, "policy is not the vault's policy")?;
    ensure(i.policy.institution_id == it.institution_id && i.policy.environment_id == it.environment_id, "policy belongs to another institution or environment")?;
    let w = &i.wallet;
    ensure(w.chain_wallet_id == it.chain_wallet_id, "chain wallet is not the intent's wallet")?;
    ensure(w.vault_id == it.vault_id, "chain wallet is not in the intent's vault")?;
    ensure(w.chain_profile_id == i.profile.chain_profile_id, "chain wallet is enrolled on another chain profile")?;
    ensure(&w.network_id == net, "chain wallet network differs from the chain profile network")?;
    ensure(w.active, "chain wallet is not active")?;
    let k = &i.key;
    ensure(k.key_id == w.key_id && k.key_epoch == w.key_epoch, "key descriptor is not the wallet's key/epoch")?;
    ensure(k.institution_id == it.institution_id && k.environment_id == it.environment_id, "key belongs to another institution or environment")?;
    ensure(k.networks.contains(net), "key is not enrolled for the chain profile network")?;
    ensure(&i.asset.asset_id == asset_id, "registry asset is not the intent's asset")?;
    ensure(&i.asset.network_id == net, "asset is registered on a different network")?;
    let d = &i.destination;
    ensure(&d.destination_id == destination_id && d.version == *destination_version, "registry destination/version is not the intent's")?;
    ensure(&d.network_id == net, "destination is registered on a different network")?;
    ensure(i.evidence.chain_profile_id == i.profile.chain_profile_id && &i.evidence.network_id == net, "evidence is for a different chain profile or network")?;
    ensure(i.operation_family_id == family_id_for(&it.intent_id)?, "operation family is not the intent's operation family")?;
    Ok(())
}

/// The bounded template for a bounded-mode intent, exactly as the
/// independent approval client derives it: amount, destination, and fee
/// ceiling from the intent and registry, fillable fields per adapter.
fn bounded_template(i: &BuildInputs, decoded: &DecodedOperation) -> OicResult<BoundedTransferTemplate> {
    let c = &i.intent.constraints;
    Ok(BoundedTransferTemplate {
        chain_wallet_id: i.intent.chain_wallet_id.clone(),
        network_id: i.profile.network_id.clone(),
        asset_id: i.asset.asset_id.clone(),
        amount_base_units: decoded.amount(),
        destination_id: i.destination.destination_id.clone(),
        destination_version: i.destination.version,
        destination_address: i.destination.address.clone(),
        max_native_fee_base_units: c.max_network_fee_base_units,
        maximum_successful_payments: c.maximum_successful_payments,
        fillable: fillable_fields_for(&i.profile.adapter_id)?,
    })
}

/// Build, verify, and package one candidate. See the crate docs.
///
/// Pass the profile's pinned adapter and the [`BuildInputs`]. Errors:
/// `ScopeMismatch` for any inconsistent reference; any adapter build or
/// verification error (a missing mandatory evidence item fails with the
/// adapter's own error, as
/// `spl_wallet_without_source_account_fails_with_the_adapters_own_error`
/// shows). In bounded mode the result carries the
/// [`BoundedTransferTemplate`] approvers sign. Tests:
/// `solana_native_build_and_evaluate_with_exposure_and_denials` and
/// `bounded_mode_returns_a_template_the_adapter_and_signer_accept` in
/// `tests/builder.rs`.
pub fn build(adapter: &dyn ChainAdapter, inputs: &BuildInputs) -> OicResult<BuiltCandidate> {
    check_scope(adapter, inputs)?;
    let candidate = adapter.build_candidate(&build_context(inputs))?;
    package(adapter, inputs, candidate)
}

/// Build, verify, and package a higher-fee replacement of `replaced`, the
/// candidate of an earlier revision in the same operation family (RFC 0001
/// §9.4, §12.2).
///
/// How to use: fill `inputs` exactly as for [`build`] for the same intent
/// and family, with fresh evidence, a new `candidate_id`, and a
/// `candidate_revision` above `replaced.candidate_revision`. The adapter's
/// `ChainAdapter::build_fee_replacement` produces a candidate that spends
/// the same native resource (EVM: sender and nonce; Bitcoin: the same set
/// of inputs), so the authority
/// treats the two as mutually exclusive and releases the replacement while
/// the earlier one is still possibly issued. The result goes through the
/// same verification, approval package, and policy path as a first build;
/// exact-candidate approvals of the earlier revision do not cover it.
///
/// Errors: `ScopeMismatch` when `replaced` belongs to another intent or
/// family; `InvalidRequest` for a reused id or a revision that is not
/// higher; `UnsupportedCapability` from adapters without same-resource
/// replacement (build a fresh candidate with [`build`] instead, which the
/// authority releases only after the earlier one is definitively
/// invalidated); any adapter build or verification error. Test:
/// `fee_replacement_*` in `tests/builder.rs`.
pub fn build_replacement(adapter: &dyn ChainAdapter, inputs: &BuildInputs, replaced: &Candidate) -> OicResult<BuiltCandidate> {
    check_scope(adapter, inputs)?;
    if replaced.intent_id != inputs.intent.intent_id || replaced.operation_family_id != inputs.operation_family_id {
        return Err(OicError::scope("replaced candidate belongs to another intent or operation family"));
    }
    if inputs.candidate_revision <= replaced.candidate_revision || inputs.candidate_id == replaced.candidate_id {
        return Err(OicError::invalid_request("a replacement needs a new candidate id and a higher revision"));
    }
    let candidate = adapter.build_fee_replacement(&build_context(inputs), replaced)?;
    package(adapter, inputs, candidate)
}

/// Build, verify, and package a fee-only cancellation of `replaced`, a
/// possibly issued candidate of the same intent and family (RFC 0001 §9.4,
/// §12.2).
///
/// How to use: fill `inputs` as for [`build_replacement`] (fresh evidence,
/// a new `candidate_id`, a revision above `replaced`'s). The adapter's
/// `ChainAdapter::build_cancellation` produces a transaction that consumes
/// the same native resource and moves nothing (EVM: zero value from the
/// wallet to itself at the same nonce). It is verified against
/// `AuthorizationTarget::Cancellation`, has no bounded template whatever the
/// intent's approval mode, and needs exact grants over its own preview.
///
/// Errors: as [`build_replacement`]; `UnsupportedCapability` from adapters
/// without on-chain cancellation. Test: `cancellation_*` in
/// `tests/builder.rs`.
pub fn build_cancellation(adapter: &dyn ChainAdapter, inputs: &BuildInputs, replaced: &Candidate) -> OicResult<BuiltCandidate> {
    check_scope(adapter, inputs)?;
    if replaced.intent_id != inputs.intent.intent_id || replaced.operation_family_id != inputs.operation_family_id {
        return Err(OicError::scope("replaced candidate belongs to another intent or operation family"));
    }
    if inputs.candidate_revision <= replaced.candidate_revision || inputs.candidate_id == replaced.candidate_id {
        return Err(OicError::invalid_request("a cancellation needs a new candidate id and a higher revision"));
    }
    let candidate = adapter.build_cancellation(&build_context(inputs), replaced)?;
    package(adapter, inputs, candidate)
}

fn build_context(inputs: &BuildInputs) -> BuildContext {
    BuildContext {
        intent: inputs.intent.clone(),
        wallet: inputs.wallet.clone(),
        key: inputs.key.clone(),
        asset: inputs.asset.clone(),
        destination: inputs.destination.clone(),
        profile: inputs.profile.clone(),
        evidence: inputs.evidence.clone(),
        candidate_id: inputs.candidate_id.clone(),
        candidate_revision: inputs.candidate_revision,
        operation_family_id: inputs.operation_family_id.clone(),
        built_at: inputs.built_at,
    }
}

/// Re-verify an adapter-built `candidate` from its bytes and assemble the
/// approval package (shared by [`build`] and [`build_replacement`]).
fn package(adapter: &dyn ChainAdapter, inputs: &BuildInputs, candidate: Candidate) -> OicResult<BuiltCandidate> {
    if candidate.candidate_id != inputs.candidate_id
        || candidate.candidate_revision != inputs.candidate_revision
        || candidate.operation_family_id != inputs.operation_family_id
    {
        return Err(OicError::unverifiable("adapter built a candidate with another id, revision, or family"));
    }
    if candidate.evidence_bundle_hash != evidence_hash(&inputs.evidence)? {
        return Err(OicError::unverifiable("adapter bound the candidate to a different evidence bundle"));
    }
    let vctx = VerifyContext {
        profile: &inputs.profile,
        wallet: &inputs.wallet,
        key: &inputs.key,
        asset: &inputs.asset,
        destination: &inputs.destination,
        evidence: &inputs.evidence,
    };
    // Bytes that decode to a cancellation are verified only as one, and
    // never get a bounded template.
    let cancellation = adapter.decode_candidate(&candidate, &vctx)?.is_cancellation();
    let target = if cancellation { AuthorizationTarget::Cancellation(&inputs.intent) } else { AuthorizationTarget::Intent(&inputs.intent) };
    let against_intent = adapter.verify_candidate(&candidate, &target, &vctx)?;
    if decoded_operation_hash(&against_intent.decoded)? != against_intent.decoded_operation_hash {
        return Err(OicError::unverifiable("adapter decoded-operation hash is inconsistent"));
    }
    if against_intent.signing_payloads != candidate.signing_payloads {
        return Err(OicError::unverifiable("re-derived signing payloads differ from the built candidate's payloads"));
    }
    let (verified, template) = match inputs.intent.constraints.approval_mode {
        _ if cancellation => (against_intent, None),
        ApprovalMode::ExactCandidate => (against_intent, None),
        ApprovalMode::BoundedDirectTransfer => {
            let t = bounded_template(inputs, &against_intent.decoded)?;
            let v = adapter.verify_candidate(&candidate, &AuthorizationTarget::Template(&t), &vctx)?;
            if v.decoded_operation_hash != against_intent.decoded_operation_hash || v.signing_payloads != against_intent.signing_payloads {
                return Err(OicError::unverifiable("template verification decodes a different operation than intent verification"));
            }
            (v, Some(t))
        }
    };
    let ph = preview_hash(&candidate.candidate_id, candidate.candidate_revision, verified.decoded_operation_hash, candidate.evidence_bundle_hash);
    let package = ApprovalPackage {
        schema_version: ApprovalPackage::SCHEMA_VERSION,
        intent: inputs.intent.clone(),
        candidate: candidate.clone(),
        vault: inputs.vault.clone(),
        wallet: inputs.wallet.clone(),
        key: inputs.key.clone(),
        asset: inputs.asset.clone(),
        destination: inputs.destination.clone(),
        policy: inputs.policy.clone(),
        evidence: inputs.evidence.clone(),
    };
    Ok(BuiltCandidate { decoded: verified.decoded.clone(), candidate, verified, preview_hash: ph, template, package })
}

/// Verify `grants` against the enrolled `approvers` (any invalid grant fails
/// the whole set) and run the pinned policy kernel for `built` under
/// `policy` at the authority's `expected_policy_epoch` and `exposure`.
///
/// `policy` must be the bundle the candidate was built under
/// (`StalePolicy` otherwise): the envelope commits to the package's policy.
///
/// Returns the kernel's [`Decision`], the approvers whose grants verified,
/// and the matched rule. A grant that fails verification fails the whole
/// call; it is never silently dropped.
/// The result is a preview: the authority repeats the check at reservation
/// and every signer recomputes it. Test:
/// `tests/builder.rs::solana_native_build_and_evaluate_with_exposure_and_denials`.
pub fn evaluate(
    built: &BuiltCandidate,
    policy: &PolicyBundle,
    expected_policy_epoch: Epoch,
    grants: &[ApprovalGrant],
    approvers: &[ApproverCredential],
    exposure: &ExposureView,
    now: UnixSeconds,
) -> OicResult<Evaluation> {
    let p = &built.package;
    let ph = policy_hash(policy)?;
    if ph != policy_hash(&p.policy)? {
        return Err(OicError::new(ErrorCode::StalePolicy, "policy differs from the policy the candidate was built under"));
    }
    let verified_approvers = verify_grants(grants, approvers, now)?;
    let decision = oic_policy_kernel::evaluate(&PolicyInput {
        policy,
        policy_hash: ph,
        expected_policy_epoch,
        intent: &p.intent,
        intent_hash: intent_hash(&p.intent)?,
        verified: &built.verified,
        grants,
        destination: &p.destination,
        asset: &p.asset,
        vault: &p.vault,
        evidence: &p.evidence,
        freshness: FreshnessContext { now },
        exposure,
        candidate_id: &built.candidate.candidate_id,
        candidate_revision: built.candidate.candidate_revision,
        preview_hash: built.preview_hash,
    });
    let matched_rule = match &decision {
        Decision::Allow { rule_id } | Decision::RequireApprovals { rule_id, .. } => {
            Some(policy.rules.iter().find(|r| &r.rule_id == rule_id).cloned().ok_or_else(|| OicError::internal("kernel named a rule not in the policy"))?)
        }
        Decision::Deny { .. } => None,
    };
    Ok(Evaluation { decision, approvers: verified_approvers, matched_rule })
}

/// The approval requirement of the rule the kernel would consult for
/// `built`: `(rule_id, required_approvals, approval_roles)`. `None` when no
/// rule matches (the kernel denies) or the matched rule is the automated
/// zero-approval path. The count is the rule's
/// [`PolicyRule::required_approvals_for`] the intent's amount, so an amount
/// above an approval tier's threshold reports that tier's quorum. This
/// explains a requirement; it never decides.
///
/// Verify: `cargo test -p oic-service-builder --test builder`.
pub fn required_approvals(policy: &PolicyBundle, built: &BuiltCandidate) -> Option<(String, u8, Vec<ApprovalRole>)> {
    let rule = match_rule(policy, &built.package.vault, &built.package.intent).ok()?;
    let IntentOperation::AssetTransfer { amount_base_units, .. } = &built.package.intent.operation;
    // The kernel counts approvals against the operation's outflow, which is
    // zero for a cancellation.
    let outflow = if built.decoded.is_cancellation() { Amount::ZERO } else { *amount_base_units };
    let required = rule.required_approvals_for(outflow);
    if required == 0 {
        return None;
    }
    Some((rule.rule_id.clone(), required, rule.approval_roles.clone()))
}

/// The authorization envelope body (RFC 0001 §3.3) for `built`, bound to
/// `grants`, the signer session, the participant set, and the issuance
/// deadline. The reservation id is the deterministic id the authority will
/// assign (`reservation_id_for`), at reservation version 1.
///
/// Pass the same adapter and profile that built the candidate (`ScopeMismatch`
/// otherwise). Hash the result and have the authority sign it; signers
/// rebuild and compare it field for field. Test:
/// `tests/builder.rs::envelope_body_hashes_like_the_signer_and_verifies_on_evm_and_solana`.
#[allow(clippy::too_many_arguments)]
pub fn envelope_body(
    built: &BuiltCandidate,
    adapter: &dyn ChainAdapter,
    profile: &ChainProfile,
    grants: Vec<ApprovalGrant>,
    session_id: SigningSessionId,
    participant_set: Vec<ParticipantId>,
    issuance_deadline: UnixSeconds,
) -> OicResult<AuthorizationEnvelopeBody> {
    let c = &built.candidate;
    let p = &built.package;
    let manifest = adapter.manifest();
    ensure(manifest.adapter_id == c.adapter_id && manifest.adapter_version == c.adapter_version, "adapter is not the adapter that built the candidate")?;
    ensure(profile.chain_profile_id == c.chain_profile_id && profile.adapter_id == c.adapter_id, "chain profile is not the candidate's chain profile")?;
    Ok(AuthorizationEnvelopeBody {
        institution_id: p.intent.institution_id.clone(),
        environment_id: p.intent.environment_id.clone(),
        vault_id: p.vault.vault_id.clone(),
        chain_wallet_id: p.wallet.chain_wallet_id.clone(),
        intent_id: p.intent.intent_id.clone(),
        intent_hash: intent_hash(&p.intent)?,
        operation_family_id: c.operation_family_id.clone(),
        candidate_id: c.candidate_id.clone(),
        candidate_revision: c.candidate_revision,
        chain_profile_id: profile.chain_profile_id.clone(),
        chain_profile_hash: profile.hash()?,
        key_id: p.key.key_id.clone(),
        key_epoch: p.key.key_epoch,
        public_key_hash: public_key_hash(&p.key.public_key)?,
        adapter_id: c.adapter_id.clone(),
        adapter_version: manifest.adapter_version,
        verifier_build_hash: manifest.verifier_build_hash,
        policy_id: p.policy.policy_id.clone(),
        policy_epoch: p.policy.policy_epoch,
        policy_hash: policy_hash(&p.policy)?,
        allowlist_version: p.policy.allowlist_version,
        native_unsigned_bytes: c.native_unsigned_bytes.clone(),
        native_signing_payloads: built.verified.signing_payloads.clone(),
        decoded_operation_hash: built.verified.decoded_operation_hash,
        evidence_bundle_hash: c.evidence_bundle_hash,
        destination_hash: destination_hash(&p.destination)?,
        asset_hash: asset_hash(&p.asset)?,
        wallet_hash: chain_wallet_hash(&p.wallet)?,
        vault_hash: vault_hash(&p.vault)?,
        key_descriptor_hash: key_descriptor_hash(&p.key)?,
        approval_grants: grants,
        budget_reservation_id: reservation_id_for(&c.operation_family_id, &c.candidate_id, c.candidate_revision)?,
        reservation_version: 1,
        resource_reservations: built.verified.claims.resources.clone(),
        maximum_asset_outflows: built.verified.claims.asset_outflows.clone(),
        maximum_native_fees: built.verified.claims.native_fees.clone(),
        issuance_deadline,
        expected_chain_validity_constraints: adapter.validity_constraints(c, &p.evidence)?,
        signer_session_id: session_id,
        participant_set,
    })
}

/// The signer's view of an approval package: the same objects, in the
/// `oic_signer::SigningMaterials` shape each signer verifies before signing.
/// Infallible; it copies fields.
pub fn signing_materials(package: &ApprovalPackage) -> SigningMaterials {
    SigningMaterials {
        intent: package.intent.clone(),
        candidate: package.candidate.clone(),
        vault: package.vault.clone(),
        wallet: package.wallet.clone(),
        key: package.key.clone(),
        asset: package.asset.clone(),
        destination: package.destination.clone(),
        policy: package.policy.clone(),
        evidence: package.evidence.clone(),
    }
}
