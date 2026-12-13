//! The signer's administrative trust configuration (RFC 0001 §4.2, §1.2).
//!
//! Which verifier builds and chain profiles a signer accepts is not a local
//! setting: it is a [`SignerTrustConfig`] the administrative quorum signs.
//! Configurations are ordered: each names its predecessor's
//! [`signer_trust_hash`] and is exactly one `config_epoch` above it.
//!
//! A running signer takes a newer configuration, or a newer
//! [`MaterialEnrollment`], only through [`crate::Signer::propose_trust_change`].
//! The signer computes the before/after [`ConfigDiff`] itself
//! ([`signer_trust_diff`], [`oic_authorization_state::material_enrollment_diff`]):
//! a narrowing change applies at once, a widening one waits the in-force
//! configuration's `privilege_expansion_delay_seconds`, measured on the
//! signer's own clock from the moment it first saw the change, and is then
//! applied by [`crate::Signer::activate_due_trust_changes`]. Each step emits a
//! [`crate::SignerEvent`] for the audit log. Shortening the delay is itself a
//! widening change, so it waits the old delay.
//!
//! How to use: sign the first configuration with
//! [`sign_signer_trust_config`] at `config_epoch` 1 with no predecessor and
//! put it in [`crate::TrustRoots::trust_config`]. For a change, build the
//! next one with [`SignerTrustConfig::successor`], have the administrators
//! sign it, and propose it to every signer. Store the configuration a signer
//! reports in force ([`crate::Signer::trust_config`]) where its next open
//! reads it: `Signer::open` refuses a configuration newer than the one the
//! signer last put in force, so a restart cannot skip the delay.
//!
//! Tests: `crates/signer/tests/trust_changes.rs`.

use oic_adapter_api::ChainProfile;
use oic_authorization_state::{ConfigDiff, DiffEntry};
use oic_canonical_encoding::domain_hash;
use oic_domain_types::*;
use oic_policy_kernel::count_quorum_signatures;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;

/// The verifier builds and chain profiles a signer accepts, and the delay
/// for widening its trust, signed by the administrative quorum.
///
/// `administrative_signatures` sign [`signer_trust_hash`], which covers every
/// other field. See the module docs for ordering and activation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignerTrustConfig {
    /// Institution (security root) this configuration belongs to.
    pub institution_id: InstitutionId,
    /// Environment this configuration belongs to.
    pub environment_id: EnvironmentId,
    /// Position in the configuration sequence; the first is 1.
    pub config_epoch: Epoch,
    /// [`signer_trust_hash`] of the configuration at `config_epoch - 1`;
    /// `None` exactly at epoch 1.
    pub previous_config_hash: Option<Hash32>,
    /// Adapter id -> verifier build hashes the signer accepts for it. The
    /// signer's own pinned adapter build must be listed for it to sign.
    pub accepted_verifier_builds: BTreeMap<AdapterId, BTreeSet<Hash32>>,
    /// Enrolled chain profiles; an envelope's `chain_profile_id` and
    /// `chain_profile_hash` must match one. Ids are unique.
    pub chain_profiles: Vec<ChainProfile>,
    /// How long a widening change to this configuration or to the material
    /// enrollment waits on each signer before it applies.
    pub privilege_expansion_delay_seconds: u64,
    /// Administrative-quorum signatures over [`signer_trust_hash`].
    pub administrative_signatures: Vec<CredentialSignature>,
}

impl SignerTrustConfig {
    /// An unsigned first configuration (`config_epoch` 1, no predecessor).
    pub fn genesis(
        institution_id: InstitutionId,
        environment_id: EnvironmentId,
        accepted_verifier_builds: BTreeMap<AdapterId, BTreeSet<Hash32>>,
        chain_profiles: Vec<ChainProfile>,
        privilege_expansion_delay_seconds: u64,
    ) -> Self {
        SignerTrustConfig {
            institution_id,
            environment_id,
            config_epoch: Epoch(1),
            previous_config_hash: None,
            accepted_verifier_builds,
            chain_profiles,
            privilege_expansion_delay_seconds,
            administrative_signatures: vec![],
        }
    }

    /// An unsigned copy one epoch up that names this configuration as its
    /// predecessor; change its fields, then sign it.
    pub fn successor(&self) -> OicResult<Self> {
        Ok(SignerTrustConfig {
            config_epoch: Epoch(self.config_epoch.0.checked_add(1).ok_or_else(|| OicError::internal("signer trust epoch exhausted"))?),
            previous_config_hash: Some(signer_trust_hash(self)?),
            administrative_signatures: vec![],
            ..self.clone()
        })
    }

    /// Whether `build` is accepted for `adapter_id`.
    pub fn accepts_build(&self, adapter_id: &AdapterId, build: &Hash32) -> bool {
        self.accepted_verifier_builds.get(adapter_id).is_some_and(|v| v.contains(build))
    }
}

/// The signed portion of a [`SignerTrustConfig`]: every field except
/// `administrative_signatures`.
#[derive(Clone, Debug, Serialize)]
pub struct SignerTrustConfigUnsigned<'a> {
    /// See [`SignerTrustConfig`].
    pub institution_id: &'a InstitutionId,
    /// See [`SignerTrustConfig`].
    pub environment_id: &'a EnvironmentId,
    /// See [`SignerTrustConfig`].
    pub config_epoch: Epoch,
    /// See [`SignerTrustConfig`].
    pub previous_config_hash: Option<Hash32>,
    /// See [`SignerTrustConfig`].
    pub accepted_verifier_builds: &'a BTreeMap<AdapterId, BTreeSet<Hash32>>,
    /// See [`SignerTrustConfig`].
    pub chain_profiles: &'a [ChainProfile],
    /// See [`SignerTrustConfig`].
    pub privilege_expansion_delay_seconds: u64,
}

impl<'a> From<&'a SignerTrustConfig> for SignerTrustConfigUnsigned<'a> {
    fn from(c: &'a SignerTrustConfig) -> Self {
        SignerTrustConfigUnsigned {
            institution_id: &c.institution_id,
            environment_id: &c.environment_id,
            config_epoch: c.config_epoch,
            previous_config_hash: c.previous_config_hash,
            accepted_verifier_builds: &c.accepted_verifier_builds,
            chain_profiles: &c.chain_profiles,
            privilege_expansion_delay_seconds: c.privilege_expansion_delay_seconds,
        }
    }
}

/// `SHA256("OIC/SIGNER_TRUST/v1" || CanonicalEncode(SignerTrustConfigUnsigned))`.
pub fn signer_trust_hash(c: &SignerTrustConfig) -> OicResult<Hash32> {
    domain_hash(domains::SIGNER_TRUST, &SignerTrustConfigUnsigned::from(c))
}

/// Add `admins`' Ed25519 signatures over [`signer_trust_hash`].
pub fn sign_signer_trust_config(mut c: SignerTrustConfig, admins: &[(CredentialId, ed25519_dalek::SigningKey)]) -> OicResult<SignerTrustConfig> {
    use ed25519_dalek::Signer as _;
    let h = signer_trust_hash(&c)?;
    c.administrative_signatures = admins
        .iter()
        .map(|(id, k)| CredentialSignature {
            credential_id: id.clone(),
            signature: SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: Bytes(k.sign(&h.0).to_bytes().to_vec()) },
        })
        .collect();
    Ok(c)
}

/// Check `c` on its own: at least `quorum` distinct admin signatures over
/// [`signer_trust_hash`] (`InvalidSignature`), this institution and
/// environment (`InvalidRequest`), a predecessor exactly when the epoch is
/// above 1, and unique chain profile ids.
pub fn verify_signer_trust_config(
    c: &SignerTrustConfig,
    institution_id: &InstitutionId,
    environment_id: &EnvironmentId,
    admin_keys: &[(CredentialId, ed25519_dalek::VerifyingKey)],
    quorum: u8,
) -> OicResult<()> {
    if quorum == 0 {
        return Err(OicError::invalid_request("administrative quorum must be at least 1"));
    }
    if &c.institution_id != institution_id || &c.environment_id != environment_id {
        return Err(OicError::invalid_request("signer trust configuration belongs to another institution or environment"));
    }
    if c.config_epoch.0 == 0 || (c.config_epoch.0 == 1) != c.previous_config_hash.is_none() {
        return Err(OicError::invalid_request("signer trust configuration names a predecessor exactly when its epoch is above 1"));
    }
    let ids: BTreeSet<_> = c.chain_profiles.iter().map(|p| &p.chain_profile_id).collect();
    if ids.len() != c.chain_profiles.len() {
        return Err(OicError::invalid_request("signer trust configuration lists a chain profile id twice"));
    }
    let h = signer_trust_hash(c)?;
    let n = count_quorum_signatures(&h.0, &c.administrative_signatures, admin_keys);
    if n < usize::from(quorum) {
        return Err(OicError::invalid_signature(format!("signer trust configuration administrative quorum not met: {n} of {quorum}")));
    }
    Ok(())
}

fn show<T: Debug>(v: &T) -> String {
    format!("{v:?}")
}

fn push<T: Debug + PartialEq>(out: &mut Vec<DiffEntry>, path: String, before: &T, after: &T, widens: bool) {
    if before != after {
        out.push(DiffEntry { path, before: Some(show(before)), after: Some(show(after)), widens });
    }
}

fn gains<T: PartialEq>(before: &[T], after: &[T]) -> bool {
    after.iter().any(|a| !before.contains(a))
}

/// Diff a proposed signer trust configuration against the one in force
/// (`None` before the first, where everything is new and widens).
///
/// A newly accepted verifier build or chain profile widens; a removed one
/// narrows. A changed profile (matched by `chain_profile_id`) widens when it
/// moves to another adapter, network or binding, changes its finality
/// commitment, accepts a new transaction version or evidence trust level,
/// lowers its finality depth, allows older evidence, or trusts a new or
/// changed evidence source (dropping one narrows); a new display name
/// does not widen. A shorter `privilege_expansion_delay_seconds` widens.
/// Epochs, the predecessor hash and signatures are not compared.
pub fn signer_trust_diff(before: Option<&SignerTrustConfig>, after: &SignerTrustConfig) -> ConfigDiff {
    let mut out = Vec::new();
    let empty_builds = BTreeMap::new();
    let before_builds = before.map_or(&empty_builds, |b| &b.accepted_verifier_builds);
    let adapters: BTreeSet<&AdapterId> = before_builds.keys().chain(after.accepted_verifier_builds.keys()).collect();
    let none = BTreeSet::new();
    for adapter in adapters {
        let b = before_builds.get(adapter).unwrap_or(&none);
        let a = after.accepted_verifier_builds.get(adapter).unwrap_or(&none);
        for h in a.difference(b) {
            out.push(DiffEntry { path: format!("accepted_verifier_builds[{adapter}][{}]", h.to_hex()), before: None, after: Some("accepted".into()), widens: true });
        }
        for h in b.difference(a) {
            out.push(DiffEntry { path: format!("accepted_verifier_builds[{adapter}][{}]", h.to_hex()), before: Some("accepted".into()), after: None, widens: false });
        }
    }
    let before_profiles = before.map_or(&[][..], |b| &b.chain_profiles[..]);
    for a in &after.chain_profiles {
        let p = |f: &str| format!("chain_profiles[{}].{f}", a.chain_profile_id);
        match before_profiles.iter().find(|b| b.chain_profile_id == a.chain_profile_id) {
            None => out.push(DiffEntry { path: format!("chain_profiles[{}]", a.chain_profile_id), before: None, after: Some(show(a)), widens: true }),
            Some(b) => {
                // Exhaustive, so a new profile field cannot go undiffed.
                let ChainProfile {
                    chain_profile_id: _,
                    adapter_id: _,
                    network_id: _,
                    network_binding: _,
                    display_name: _,
                    accepted_versions: _,
                    finality_commitment: _,
                    finality_depth: _,
                    max_evidence_age_seconds: _,
                    accepted_trust_levels: _,
                    evidence_sources: _,
                } = a;
                push(&mut out, p("adapter_id"), &b.adapter_id, &a.adapter_id, true);
                push(&mut out, p("network_id"), &b.network_id, &a.network_id, true);
                push(&mut out, p("network_binding"), &b.network_binding, &a.network_binding, true);
                push(&mut out, p("display_name"), &b.display_name, &a.display_name, false);
                push(&mut out, p("accepted_versions"), &b.accepted_versions, &a.accepted_versions, gains(&b.accepted_versions, &a.accepted_versions));
                push(&mut out, p("finality_commitment"), &b.finality_commitment, &a.finality_commitment, true);
                push(&mut out, p("finality_depth"), &b.finality_depth, &a.finality_depth, a.finality_depth < b.finality_depth);
                push(&mut out, p("max_evidence_age_seconds"), &b.max_evidence_age_seconds, &a.max_evidence_age_seconds, a.max_evidence_age_seconds > b.max_evidence_age_seconds);
                push(
                    &mut out,
                    p("accepted_trust_levels"),
                    &b.accepted_trust_levels,
                    &a.accepted_trust_levels,
                    gains(&b.accepted_trust_levels, &a.accepted_trust_levels),
                );
                // Each source by id: trusting a new source, or a changed key,
                // failure domain or kind under an id, widens; dropping one narrows.
                for src in &a.evidence_sources {
                    let path = p(&format!("evidence_sources[{}]", src.source_id));
                    match b.evidence_sources.iter().find(|o| o.source_id == src.source_id) {
                        None => out.push(DiffEntry { path, before: None, after: Some(show(src)), widens: true }),
                        Some(old) => push(&mut out, path, old, src, true),
                    }
                }
                for old in b.evidence_sources.iter().filter(|o| !a.evidence_sources.iter().any(|n| n.source_id == o.source_id)) {
                    out.push(DiffEntry { path: p(&format!("evidence_sources[{}]", old.source_id)), before: Some(show(old)), after: None, widens: false });
                }
            }
        }
    }
    for b in before_profiles.iter().filter(|b| !after.chain_profiles.iter().any(|a| a.chain_profile_id == b.chain_profile_id)) {
        out.push(DiffEntry { path: format!("chain_profiles[{}]", b.chain_profile_id), before: Some(show(b)), after: None, widens: false });
    }
    if let Some(b) = before {
        push(
            &mut out,
            "privilege_expansion_delay_seconds".into(),
            &b.privilege_expansion_delay_seconds,
            &after.privilege_expansion_delay_seconds,
            after.privilege_expansion_delay_seconds < b.privilege_expansion_delay_seconds,
        );
    } else {
        out.push(DiffEntry {
            path: "privilege_expansion_delay_seconds".into(),
            before: None,
            after: Some(after.privilege_expansion_delay_seconds.to_string()),
            widens: true,
        });
    }
    ConfigDiff::from_entries(out)
}

/// Which trust object a [`TrustChange`] replaces.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustChangeKind {
    /// The [`SignerTrustConfig`].
    SignerTrust,
    /// The [`MaterialEnrollment`].
    MaterialEnrollment,
}

/// A newer admin-signed trust object proposed to a running signer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustChange {
    /// The next signer trust configuration.
    SignerTrust(SignerTrustConfig),
    /// A newer material enrollment.
    MaterialEnrollment(MaterialEnrollment),
}

impl TrustChange {
    /// Which object this change replaces.
    pub fn kind(&self) -> TrustChangeKind {
        match self {
            TrustChange::SignerTrust(_) => TrustChangeKind::SignerTrust,
            TrustChange::MaterialEnrollment(_) => TrustChangeKind::MaterialEnrollment,
        }
    }

    /// `config_epoch` or `enrollment_epoch`.
    pub fn epoch(&self) -> Epoch {
        match self {
            TrustChange::SignerTrust(c) => c.config_epoch,
            TrustChange::MaterialEnrollment(e) => e.enrollment_epoch,
        }
    }

    /// The hash the administrators signed.
    pub fn hash(&self) -> OicResult<Hash32> {
        match self {
            TrustChange::SignerTrust(c) => signer_trust_hash(c),
            TrustChange::MaterialEnrollment(e) => oic_policy_kernel::material_enrollment_hash(e),
        }
    }
}

/// Where a proposed trust change stands on one signer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustChangeState {
    /// In force since `at`.
    Active { at: UnixSeconds },
    /// Widening; applies at or after `activates_at`.
    Scheduled { activates_at: UnixSeconds },
}

/// What [`crate::Signer::propose_trust_change`] and
/// [`crate::Signer::activate_due_trust_changes`] report for one change.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustChangeOutcome {
    /// Which object changed.
    pub kind: TrustChangeKind,
    /// Its epoch.
    pub epoch: Epoch,
    /// The hash the administrators signed.
    pub hash: Hash32,
    /// Before/after diff against the object in force when it was proposed.
    pub diff: ConfigDiff,
    /// Active or scheduled.
    pub state: TrustChangeState,
}
