//! The signer's administrative trust configuration (RFC 0001 §4.2, §1.2).
//!
//! What a signer trusts is not a local setting: it is a [`SignerTrustConfig`]
//! the administrative quorum signs. It holds the signer's
//! [`SignerGovernance`] (the administrative keys and quorum, the D1
//! authority's receipt key, and the approver credentials), the verifier
//! builds and chain profiles it accepts, and the expansion delay.
//! Configurations are ordered: each names its predecessor's
//! [`signer_trust_hash`] and is exactly one `config_epoch` above it.
//!
//! Every configuration carries a quorum of its *own* administrative keys
//! (so a newly added administrator proves it holds its key), and a successor
//! also carries a quorum of its *predecessor's* keys (the administrators in
//! office authorize their replacement).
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
//! With a [`TrustChangeStore`] ([`crate::Signer::with_trust_change_store`]) a
//! scheduled change survives a restart with its original activation time.
//! Each scheduled time is also raised as a rollback-protected floor in the
//! one-time ledger, so an edited store cannot move it earlier.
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

use ed25519_dalek::VerifyingKey;
use oic_adapter_api::ChainProfile;
use oic_approval_verifier::ApproverCredential;
use oic_authorization_state::{ConfigDiff, DiffEntry};
use oic_canonical_encoding::domain_hash;
use oic_domain_types::*;
use oic_policy_kernel::count_quorum_signatures;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Who a signer takes administrative acts, receipts and approvals from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignerGovernance {
    /// Administrative keys that sign policies, destinations, the material
    /// enrollment and the next [`SignerTrustConfig`]. Credential ids are unique.
    pub admin_keys: Vec<(CredentialId, VerifyingKey)>,
    /// Administrative signatures required; at least 1 and at most
    /// `admin_keys.len()`.
    pub admin_quorum: u8,
    /// Key id of the D1 authorization-state authority.
    pub authority_key_id: KeyId,
    /// Ed25519 key that signs D1 `Reserved` and `Release` receipts; receipts
    /// signed by any other key fail with `InvalidSignature`.
    pub authority_pubkey: VerifyingKey,
    /// Approver credentials grants are verified against (the D1 profile).
    /// Credential ids are unique.
    pub approvers: Vec<ApproverCredential>,
}

/// The governance, verifier builds and chain profiles a signer accepts, and
/// the delay for widening its trust, signed by the administrative quorum.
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
    /// Administrative keys and quorum, authority key, approvers.
    pub governance: SignerGovernance,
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
        governance: SignerGovernance,
        accepted_verifier_builds: BTreeMap<AdapterId, BTreeSet<Hash32>>,
        chain_profiles: Vec<ChainProfile>,
        privilege_expansion_delay_seconds: u64,
    ) -> Self {
        SignerTrustConfig {
            institution_id,
            environment_id,
            config_epoch: Epoch(1),
            previous_config_hash: None,
            governance,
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
    pub governance: &'a SignerGovernance,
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
            governance: &c.governance,
            accepted_verifier_builds: &c.accepted_verifier_builds,
            chain_profiles: &c.chain_profiles,
            privilege_expansion_delay_seconds: c.privilege_expansion_delay_seconds,
        }
    }
}

/// `SHA256("OIC/SIGNER_TRUST/v2" || CanonicalEncode(SignerTrustConfigUnsigned))`.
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

/// Check `c` on its own: [`check_signer_trust_shape`], then at least
/// `admin_quorum` distinct signatures by its own administrative keys over
/// [`signer_trust_hash`] (`InvalidSignature`). A successor must also pass
/// [`verify_signer_trust_succession`].
pub fn verify_signer_trust_config(c: &SignerTrustConfig, institution_id: &InstitutionId, environment_id: &EnvironmentId) -> OicResult<()> {
    check_signer_trust_shape(c, institution_id, environment_id)?;
    let g = &c.governance;
    let h = signer_trust_hash(c)?;
    let n = count_quorum_signatures(&h.0, &c.administrative_signatures, &g.admin_keys);
    if n < usize::from(g.admin_quorum) {
        return Err(OicError::invalid_signature(format!("signer trust configuration administrative quorum not met: {n} of {}", g.admin_quorum)));
    }
    Ok(())
}

/// Check `c`'s content, without its signatures: this institution and
/// environment, a satisfiable quorum over unique administrative
/// credentials, unique approver and chain profile ids, and a predecessor
/// exactly when the epoch is above 1 (`InvalidRequest` for each). Use it on
/// an unsigned proposal before administrators sign it.
pub fn check_signer_trust_shape(c: &SignerTrustConfig, institution_id: &InstitutionId, environment_id: &EnvironmentId) -> OicResult<()> {
    if &c.institution_id != institution_id || &c.environment_id != environment_id {
        return Err(OicError::invalid_request("signer trust configuration belongs to another institution or environment"));
    }
    if c.config_epoch.0 == 0 || (c.config_epoch.0 == 1) != c.previous_config_hash.is_none() {
        return Err(OicError::invalid_request("signer trust configuration names a predecessor exactly when its epoch is above 1"));
    }
    let g = &c.governance;
    if g.admin_quorum == 0 || g.admin_keys.len() < usize::from(g.admin_quorum) {
        return Err(OicError::invalid_request("administrative quorum must be at least 1 and satisfiable"));
    }
    let admins: BTreeSet<_> = g.admin_keys.iter().map(|(id, _)| id).collect();
    let approvers: BTreeSet<_> = g.approvers.iter().map(|a| &a.credential_id).collect();
    let profiles: BTreeSet<_> = c.chain_profiles.iter().map(|p| &p.chain_profile_id).collect();
    if admins.len() != g.admin_keys.len() || approvers.len() != g.approvers.len() || profiles.len() != c.chain_profiles.len() {
        return Err(OicError::invalid_request("signer trust configuration lists an administrator, approver or chain profile id twice"));
    }
    Ok(())
}

/// Check, without signatures, that `next` can follow `current`: exactly one
/// epoch above it and naming its hash (`Conflict` otherwise), and keeping
/// the key of every administrator credential it keeps (`InvalidRequest`).
/// A changed key under the same credential id could never collect both the
/// predecessor's and its own quorum, since a credential signs once: rotate
/// a key by adding it under a new credential id, then removing the old one.
pub fn check_signer_trust_order(current: &SignerTrustConfig, next: &SignerTrustConfig) -> OicResult<()> {
    if next.config_epoch.0 != current.config_epoch.0.saturating_add(1) || next.previous_config_hash != Some(signer_trust_hash(current)?) {
        return Err(OicError::new(
            ErrorCode::Conflict,
            format!("signer trust configuration must be epoch {} naming the configuration {} in force", current.config_epoch.0 + 1, current.config_epoch),
        ));
    }
    let before: BTreeMap<_, _> = current.governance.admin_keys.iter().map(|(id, k)| (id, k)).collect();
    if let Some((id, _)) = next.governance.admin_keys.iter().find(|(id, k)| before.get(id).is_some_and(|old| *old != k)) {
        return Err(OicError::invalid_request(format!(
            "administrator {id} keeps its credential id with a new key; add the new key under a new credential id, then remove the old one"
        )));
    }
    Ok(())
}

/// Check that `next` follows `current` ([`check_signer_trust_order`]) and
/// is signed by a quorum of `current`'s administrative keys
/// (`InvalidSignature`).
pub fn verify_signer_trust_succession(current: &SignerTrustConfig, next: &SignerTrustConfig) -> OicResult<()> {
    check_signer_trust_order(current, next)?;
    let g = &current.governance;
    let n = count_quorum_signatures(&signer_trust_hash(next)?.0, &next.administrative_signatures, &g.admin_keys);
    if n < usize::from(g.admin_quorum) {
        return Err(OicError::invalid_signature(format!("the administrators in force did not authorize this configuration: {n} of {}", g.admin_quorum)));
    }
    Ok(())
}

/// How a diff shows a value to the administrators who approve it: ids and
/// numbers as written, keys and byte strings as lowercase hex, enums by
/// their snake_case API name (an exhaustive match, so a new variant must be
/// named here). Never Rust `Debug` output.
trait Readable {
    fn readable(&self) -> String;
}

macro_rules! readable_display {
    ($($t:ty),*) => {$(impl Readable for $t {
        fn readable(&self) -> String {
            self.to_string()
        }
    })*};
}
readable_display!(String, u8, u64, AdapterId, NetworkId, KeyId, CredentialId);

impl Readable for Bytes {
    fn readable(&self) -> String {
        self.to_hex()
    }
}

impl Readable for VerifyingKey {
    fn readable(&self) -> String {
        hex_key(self)
    }
}

impl Readable for EvidenceTrustLevel {
    fn readable(&self) -> String {
        match self {
            EvidenceTrustLevel::ValidatingNode => "validating_node",
            EvidenceTrustLevel::TrustedProviderCrossChecked => "trusted_provider_cross_checked",
            EvidenceTrustLevel::SingleProvider => "single_provider",
            EvidenceTrustLevel::DevelopmentSimulator => "development_simulator",
        }
        .into()
    }
}

impl Readable for ApprovalRole {
    fn readable(&self) -> String {
        match self {
            ApprovalRole::TreasuryApprover => "treasury_approver",
            ApprovalRole::SecurityApprover => "security_approver",
            ApprovalRole::Administrator => "administrator",
            ApprovalRole::Automated => "automated",
        }
        .into()
    }
}

impl<T: Readable> Readable for Vec<T> {
    fn readable(&self) -> String {
        format!("[{}]", self.iter().map(Readable::readable).collect::<Vec<_>>().join(", "))
    }
}

impl Readable for ApproverCredential {
    fn readable(&self) -> String {
        let key = match &self.verifying_key {
            oic_policy_kernel::ApproverKey::Ed25519(k) => format!("ed25519 {}", hex_key(k)),
            oic_policy_kernel::ApproverKey::WebAuthn { public_key_sec1, rp_id, allowed_origins, backup_eligible, aaguid } => format!(
                "webauthn es256 {} rp_id={rp_id} origins={} backup_eligible={backup_eligible} aaguid={}",
                public_key_sec1.to_hex(),
                allowed_origins.readable(),
                aaguid.as_ref().map_or_else(|| "none".to_string(), Bytes::to_hex),
            ),
        };
        format!("credential {} role={} person={} key={key}", self.credential_id, self.role.readable(), self.person_id)
    }
}

impl Readable for ChainProfile {
    fn readable(&self) -> String {
        // Exhaustive, so a new profile field is shown too.
        let ChainProfile {
            chain_profile_id,
            adapter_id,
            network_id,
            network_binding,
            display_name,
            accepted_versions,
            finality_commitment,
            finality_depth,
            max_evidence_age_seconds,
            accepted_trust_levels,
            evidence_sources,
        } = self;
        format!(
            "profile {chain_profile_id} \"{display_name}\" adapter={adapter_id} network={network_id} binding={} versions={} finality={finality_commitment} depth={finality_depth} max_evidence_age_seconds={max_evidence_age_seconds} trust_levels={} evidence_sources={}",
            network_binding.to_hex(),
            accepted_versions.readable(),
            accepted_trust_levels.readable(),
            evidence_sources.readable(),
        )
    }
}

impl Readable for EnrolledEvidenceSource {
    fn readable(&self) -> String {
        let EnrolledEvidenceSource { source_id, failure_domain, kind, public_key } = self;
        let kind = match kind {
            EvidenceSourceKind::ValidatingNode => "validating_node",
            EvidenceSourceKind::Provider => "provider",
        };
        format!("source {source_id} kind={kind} failure_domain={failure_domain} key={} {}", public_key.scheme.readable(), public_key.bytes.to_hex())
    }
}

impl Readable for SchemeId {
    fn readable(&self) -> String {
        match self {
            SchemeId::EcdsaSecp256k1Keccak256Prehashed => "ecdsa_secp256k1_keccak256_prehashed",
            SchemeId::Ed25519Pure => "ed25519_pure",
            SchemeId::WebAuthnEs256 => "web_authn_es256",
            SchemeId::SchnorrBip340 => "schnorr_bip340",
            SchemeId::EcdsaSecp256k1Sha256dPrehashed => "ecdsa_secp256k1_sha256d_prehashed",
            SchemeId::EcdsaSecp256k1Sha256Prehashed => "ecdsa_secp256k1_sha256_prehashed",
        }
        .into()
    }
}

fn show<T: Readable>(v: &T) -> String {
    v.readable()
}

fn push<T: Readable + PartialEq>(out: &mut Vec<DiffEntry>, path: String, before: &T, after: &T, widens: bool) {
    if before != after {
        out.push(DiffEntry { path, before: Some(show(before)), after: Some(show(after)), widens });
    }
}

fn gains<T: PartialEq>(before: &[T], after: &[T]) -> bool {
    after.iter().any(|a| !before.contains(a))
}

/// One entry per keyed item added (widens), changed (widens) or removed
/// (narrows) between `before` and `after`.
fn keyed_diff<K: Ord + std::fmt::Display, V: Readable + PartialEq>(out: &mut Vec<DiffEntry>, name: &str, before: &BTreeMap<K, V>, after: &BTreeMap<K, V>) {
    for (k, a) in after {
        match before.get(k) {
            None => out.push(DiffEntry { path: format!("{name}[{k}]"), before: None, after: Some(show(a)), widens: true }),
            Some(b) => push(out, format!("{name}[{k}]"), b, a, true),
        }
    }
    for (k, b) in before.iter().filter(|(k, _)| !after.contains_key(*k)) {
        out.push(DiffEntry { path: format!("{name}[{k}]"), before: Some(show(b)), after: None, widens: false });
    }
}

fn governance_diff(out: &mut Vec<DiffEntry>, before: Option<&SignerGovernance>, after: &SignerGovernance) {
    // Exhaustive, so a new governance field cannot go undiffed.
    let SignerGovernance { admin_keys: _, admin_quorum, authority_key_id, authority_pubkey, approvers: _ } = after;
    let empty = SignerGovernance {
        admin_keys: vec![],
        admin_quorum: u8::MAX,
        authority_key_id: authority_key_id.clone(),
        authority_pubkey: *authority_pubkey,
        approvers: vec![],
    };
    let first = before.is_none();
    let b = before.unwrap_or(&empty);
    let admins = |g: &SignerGovernance| g.admin_keys.iter().map(|(id, k)| (id.clone(), *k)).collect::<BTreeMap<_, _>>();
    keyed_diff(out, "governance.admin_keys", &admins(b), &admins(after));
    if first {
        out.push(DiffEntry { path: "governance.admin_quorum".into(), before: None, after: Some(admin_quorum.to_string()), widens: true });
        out.push(DiffEntry { path: "governance.authority".into(), before: None, after: Some(format!("{authority_key_id} {}", hex_key(authority_pubkey))), widens: true });
    } else {
        push(out, "governance.admin_quorum".into(), &b.admin_quorum, admin_quorum, *admin_quorum < b.admin_quorum);
        push(out, "governance.authority_key_id".into(), &b.authority_key_id, authority_key_id, true);
        push(out, "governance.authority_pubkey".into(), &b.authority_pubkey, authority_pubkey, true);
    }
    let approver_map = |g: &SignerGovernance| g.approvers.iter().map(|a| (a.credential_id.clone(), a.clone())).collect::<BTreeMap<_, _>>();
    keyed_diff(out, "governance.approvers", &approver_map(b), &approver_map(after));
}

fn hex_key(k: &VerifyingKey) -> String {
    k.to_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

/// Diff a proposed signer trust configuration against the one in force
/// (`None` before the first, where everything is new and widens).
///
/// Governance: a new or changed administrative key, a lower quorum, a
/// different authority key, and a new or changed approver credential widen;
/// a removed administrator or approver and a higher quorum narrow. A newly
/// accepted verifier build or chain profile widens; a removed one narrows. A changed profile (matched by `chain_profile_id`) widens when it
/// moves to another adapter, network or binding, changes its finality
/// commitment, accepts a new transaction version or evidence trust level,
/// lowers its finality depth, allows older evidence, or trusts a new or
/// changed evidence source (dropping one narrows); a new display name
/// does not widen. A shorter `privilege_expansion_delay_seconds` widens.
/// Epochs, the predecessor hash and signatures are not compared.
pub fn signer_trust_diff(before: Option<&SignerTrustConfig>, after: &SignerTrustConfig) -> ConfigDiff {
    let mut out = Vec::new();
    governance_diff(&mut out, before.map(|b| &b.governance), &after.governance);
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

/// A scheduled trust change as a [`TrustChangeStore`] keeps it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledTrustChange {
    /// The admin-signed object waiting for its delay.
    pub change: TrustChange,
    /// What the signer reported when it scheduled it; `state` is `Scheduled`.
    pub outcome: TrustChangeOutcome,
}

/// Durable storage for scheduled trust changes. `store` replaces the whole
/// set and returns only once it is durable.
///
/// Use [`FileTrustChangeStore`] in a deployment and
/// [`InMemoryTrustChangeStore`] in tests; install one with
/// [`crate::Signer::with_trust_change_store`].
pub trait TrustChangeStore: Send + Sync {
    /// Every stored scheduled change.
    fn load(&self) -> OicResult<Vec<ScheduledTrustChange>>;
    /// Durably replace the stored set with `changes`.
    fn store(&self, changes: &[ScheduledTrustChange]) -> OicResult<()>;
}

/// Process-local store; shared through `Arc` it models one durable store
/// that outlives a signer instance.
#[derive(Default)]
pub struct InMemoryTrustChangeStore(parking_lot::Mutex<Vec<ScheduledTrustChange>>);

impl InMemoryTrustChangeStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }
}

impl TrustChangeStore for InMemoryTrustChangeStore {
    fn load(&self) -> OicResult<Vec<ScheduledTrustChange>> {
        Ok(self.0.lock().clone())
    }
    fn store(&self, changes: &[ScheduledTrustChange]) -> OicResult<()> {
        *self.0.lock() = changes.to_vec();
        Ok(())
    }
}

/// File format tag of [`FileTrustChangeStore`].
pub const TRUST_CHANGE_FILE_FORMAT: &str = "oic-signer-trust-changes/v1";

#[derive(Serialize, Deserialize)]
struct TrustChangeFile {
    format: String,
    changes: Vec<ScheduledTrustChange>,
}

/// File-backed store holding the canonical CBOR of
/// `{format: "oic-signer-trust-changes/v1", changes}`, replaced atomically
/// (temp file, `fsync`, rename, directory `fsync`). A missing file is an
/// empty set; an unreadable or foreign one fails with `RecoveryRequired`.
pub struct FileTrustChangeStore(pub std::path::PathBuf);

impl FileTrustChangeStore {
    /// A store at `path`; the file is created on the first scheduled change.
    pub fn new(path: impl AsRef<std::path::Path>) -> Self {
        FileTrustChangeStore(path.as_ref().to_path_buf())
    }
}

fn store_unavailable(detail: impl std::fmt::Display) -> OicError {
    OicError::new(ErrorCode::AuthorityUnavailable, format!("trust change store: {detail}"))
}

impl TrustChangeStore for FileTrustChangeStore {
    fn load(&self) -> OicResult<Vec<ScheduledTrustChange>> {
        match std::fs::read(&self.0) {
            Ok(bytes) => {
                let f: TrustChangeFile = oic_canonical_encoding::from_canonical_bytes(&bytes)
                    .map_err(|e| OicError::new(ErrorCode::RecoveryRequired, format!("trust change file unreadable: {}", e.detail)))?;
                if f.format != TRUST_CHANGE_FILE_FORMAT {
                    return Err(OicError::new(ErrorCode::RecoveryRequired, format!("unknown trust change file format {}", f.format)));
                }
                Ok(f.changes)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(vec![]),
            Err(e) => Err(store_unavailable(e)),
        }
    }

    fn store(&self, changes: &[ScheduledTrustChange]) -> OicResult<()> {
        use std::io::Write as _;
        let bytes = oic_canonical_encoding::canonical_bytes(&TrustChangeFile { format: TRUST_CHANGE_FILE_FORMAT.into(), changes: changes.to_vec() })?;
        let mut tmp = self.0.as_os_str().to_owned();
        tmp.push(".tmp");
        let tmp = std::path::PathBuf::from(tmp);
        {
            let mut f = std::fs::File::create(&tmp).map_err(store_unavailable)?;
            f.write_all(&bytes).map_err(store_unavailable)?;
            f.sync_all().map_err(store_unavailable)?;
        }
        std::fs::rename(&tmp, &self.0).map_err(store_unavailable)?;
        if let Some(dir) = self.0.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::File::open(dir).and_then(|d| d.sync_all()).map_err(store_unavailable)?;
        }
        Ok(())
    }
}
