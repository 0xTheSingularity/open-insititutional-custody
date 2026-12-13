//! Signed evidence (RFC 0001 §12.3): which enrolled sources vouch for a
//! bundle, and which trust level that supports.
//!
//! A chain profile enrolls its evidence sources
//! ([`ChainProfile::evidence_sources`]), each with a failure domain, a kind
//! (validating node or provider) and an Ed25519 key. A source signs
//! [`evidence_attestation_hash`] over the bundle's content and appends an
//! [`EvidenceAttestation`] ([`EvidenceSigner::attest`]). The verifier
//! ([`verify_evidence_attestations`], run by `check_evidence_scope`) then
//! accepts a declared trust level only when the attestations support it:
//!
//! | Declared level | Needs |
//! |---|---|
//! | `DevelopmentSimulator` | nothing (the profile and policy environment must allow it) |
//! | `SingleProvider` | one attesting enrolled source |
//! | `TrustedProviderCrossChecked` | attesting sources in two or more failure domains |
//! | `ValidatingNode` | an attesting source enrolled as a validating node |
//!
//! So the level is set by the profile's enrollment, which the envelope
//! commits to, and not by whoever assembled the bundle. Matching signatures
//! are not a proof of chain state: they bind which enrolled sources reported
//! it (§12.3 "two matching RPC responses are not a cryptographic proof").

use crate::ChainProfile;
use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use oic_domain_types::*;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

/// What one source signs: the bundle's content as that source read it.
#[derive(Serialize)]
struct AttestedContent<'a> {
    source_id: &'a EvidenceSourceId,
    observed_at: UnixSeconds,
    chain_profile_id: &'a ChainProfileId,
    network_id: &'a NetworkId,
    state: &'a StateReference,
    verifier_version: &'a str,
    items: &'a BTreeMap<String, Bytes>,
}

/// The message `source_id` signs for `ev` read at `observed_at`:
/// `SHA256("OIC/EVIDENCE_ATTESTATION/v1" || CanonicalEncode(content))` over
/// the source id, `observed_at`, profile id, network id, state, verifier
/// version and every item. The declared trust level, the sources list and
/// other attestations are not covered: the verifier derives trust from the
/// attestations themselves.
pub fn evidence_attestation_hash(ev: &EvidenceBundle, source_id: &EvidenceSourceId, observed_at: UnixSeconds) -> OicResult<Hash32> {
    oic_canonical_encoding::domain_hash(
        domains::EVIDENCE_ATTESTATION,
        &AttestedContent {
            source_id,
            observed_at,
            chain_profile_id: &ev.chain_profile_id,
            network_id: &ev.network_id,
            state: &ev.state,
            verifier_version: &ev.verifier_version,
            items: &ev.items,
        },
    )
}

/// An evidence source's signing key.
///
/// How to use it: create one per source with [`EvidenceSigner::from_seed`]
/// from a persisted secret (or [`EvidenceSigner::generate`], then persist
/// [`EvidenceSigner::seed`]); enroll [`EvidenceSigner::enrollment`] in the
/// chain profile; call [`EvidenceSigner::attest`] on every bundle the source
/// produces, after its last change. Changing the bundle's content afterwards
/// invalidates the attestation.
#[derive(Clone)]
pub struct EvidenceSigner {
    source_id: EvidenceSourceId,
    key: SigningKey,
}

impl std::fmt::Debug for EvidenceSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EvidenceSigner").field("source_id", &self.source_id).field("public_key", &Hash32(self.key.verifying_key().to_bytes()).to_hex()).finish()
    }
}

impl EvidenceSigner {
    /// The signer for `source_id` with the Ed25519 secret `seed`.
    pub fn from_seed(source_id: EvidenceSourceId, seed: [u8; 32]) -> Self {
        EvidenceSigner { source_id, key: SigningKey::from_bytes(&seed) }
    }

    /// A signer with a fresh key from the operating system's RNG. Its
    /// enrollment changes the profile hash, so persist [`Self::seed`] for a
    /// profile that must outlive the process.
    pub fn generate(source_id: EvidenceSourceId) -> Self {
        EvidenceSigner { source_id, key: SigningKey::generate(&mut rand_core::OsRng) }
    }

    /// The Ed25519 secret, for persisting in a private file.
    pub fn seed(&self) -> [u8; 32] {
        self.key.to_bytes()
    }

    /// The source identity this signer attests as.
    pub fn source_id(&self) -> &EvidenceSourceId {
        &self.source_id
    }

    /// The `Ed25519Pure` public key to enroll.
    pub fn public_key(&self) -> PublicKey {
        PublicKey { scheme: SchemeId::Ed25519Pure, bytes: Bytes(self.key.verifying_key().to_bytes().to_vec()) }
    }

    /// The profile enrollment for this source.
    pub fn enrollment(&self, kind: EvidenceSourceKind, failure_domain: impl Into<String>) -> EnrolledEvidenceSource {
        EnrolledEvidenceSource { source_id: self.source_id.clone(), failure_domain: failure_domain.into(), kind, public_key: self.public_key() }
    }

    /// Sign `bundle`'s current content as read at `bundle.observed_at`,
    /// replacing an earlier attestation of this source and adding the source
    /// to `bundle.sources`. Errors only if canonical encoding fails.
    pub fn attest(&self, bundle: &mut EvidenceBundle) -> OicResult<()> {
        let hash = evidence_attestation_hash(bundle, &self.source_id, bundle.observed_at)?;
        let signature = SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: Bytes(self.key.sign(&hash.0).to_bytes().to_vec()) };
        bundle.attestations.retain(|a| a.source_id != self.source_id);
        bundle.attestations.push(EvidenceAttestation { source_id: self.source_id.clone(), observed_at: bundle.observed_at, signature });
        if !bundle.sources.contains(&self.source_id) {
            bundle.sources.push(self.source_id.clone());
        }
        Ok(())
    }
}

/// The enrolled sources whose attestations on a bundle verified.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AttestedSources {
    /// Kind and failure domain of each attesting source, by source id.
    pub sources: BTreeMap<EvidenceSourceId, (EvidenceSourceKind, String)>,
}

impl AttestedSources {
    /// Whether these attestations support declaring `level` (see the module
    /// table).
    pub fn supports(&self, level: EvidenceTrustLevel) -> bool {
        match level {
            EvidenceTrustLevel::DevelopmentSimulator => true,
            EvidenceTrustLevel::SingleProvider => !self.sources.is_empty(),
            EvidenceTrustLevel::TrustedProviderCrossChecked => self.failure_domains() >= 2,
            EvidenceTrustLevel::ValidatingNode => self.sources.values().any(|(kind, _)| *kind == EvidenceSourceKind::ValidatingNode),
        }
    }

    /// Distinct failure domains among the attesting sources.
    pub fn failure_domains(&self) -> usize {
        self.sources.values().map(|(_, domain)| domain.as_str()).collect::<BTreeSet<_>>().len()
    }
}

/// Verify every attestation on `ev` against the profile's enrolled sources
/// and return the sources that attested.
///
/// Refusals: an attestation from a source the profile does not enroll, or
/// an enrollment that lists one source id twice or uses a key that is not
/// a valid `Ed25519Pure` key (`ScopeMismatch`); two attestations from one
/// source or a bundle whose `sources` differ from its attesting sources
/// (`UnverifiableTransaction`); a signature that does not verify
/// (`InvalidSignature`); a bundle `observed_at` later than an attestation's
/// (`StaleEvidence`: the bundle may not claim fresher reads than its
/// sources made). A bundle without attestations verifies with no sources;
/// [`AttestedSources::supports`] then allows only `DevelopmentSimulator`.
pub fn verify_evidence_attestations(profile: &ChainProfile, ev: &EvidenceBundle) -> OicResult<AttestedSources> {
    let mut enrolled: BTreeMap<&EvidenceSourceId, &EnrolledEvidenceSource> = BTreeMap::new();
    for s in &profile.evidence_sources {
        if enrolled.insert(&s.source_id, s).is_some() {
            return Err(OicError::scope(format!("profile enrolls evidence source {} twice", s.source_id)));
        }
    }
    let mut out = AttestedSources::default();
    for a in &ev.attestations {
        let source = enrolled
            .get(&a.source_id)
            .ok_or_else(|| OicError::scope(format!("evidence attested by {}, a source the profile does not enroll", a.source_id)))?;
        if out.sources.contains_key(&a.source_id) {
            return Err(OicError::unverifiable(format!("evidence carries two attestations from {}", a.source_id)));
        }
        let key: [u8; 32] = source
            .public_key
            .bytes
            .as_slice()
            .try_into()
            .ok()
            .filter(|_| source.public_key.scheme == SchemeId::Ed25519Pure)
            .ok_or_else(|| OicError::scope(format!("evidence source {} is not enrolled with an Ed25519 key", a.source_id)))?;
        let key = VerifyingKey::from_bytes(&key).map_err(|_| OicError::scope(format!("evidence source {} has an invalid Ed25519 key", a.source_id)))?;
        let signature: [u8; 64] = a
            .signature
            .bytes
            .as_slice()
            .try_into()
            .ok()
            .filter(|_| a.signature.scheme == SchemeId::Ed25519Pure)
            .ok_or_else(|| OicError::invalid_signature(format!("attestation from {} is not a 64-byte Ed25519 signature", a.source_id)))?;
        let hash = evidence_attestation_hash(ev, &a.source_id, a.observed_at)?;
        key.verify_strict(&hash.0, &ed25519_dalek::Signature::from_bytes(&signature))
            .map_err(|_| OicError::invalid_signature(format!("attestation from {} does not verify over this evidence", a.source_id)))?;
        if ev.observed_at > a.observed_at {
            return Err(OicError::stale_evidence(format!("evidence claims to be read after {} attested it", a.source_id)));
        }
        out.sources.insert(a.source_id.clone(), (source.kind, source.failure_domain.clone()));
    }
    if !out.sources.is_empty() {
        let listed: BTreeSet<&EvidenceSourceId> = ev.sources.iter().collect();
        if listed.len() != ev.sources.len() || listed != out.sources.keys().collect::<BTreeSet<_>>() {
            return Err(OicError::unverifiable("evidence sources do not match the sources that attested it"));
        }
    }
    Ok(out)
}
