//! Every live client is one enrolled evidence source (RFC 0001 §12.3).
//!
//! A client's `profile()` enrolls its `source_id` with the public key of its
//! config's `evidence_seed`, and every bundle it produces carries that
//! source's attestation (`oic_adapter_api::EvidenceSigner`). The adapters
//! then accept the bundle's declared trust level only as far as the
//! enrollment supports it: a config that declares `ValidatingNode` enrolls
//! the source as a validating node, any other level as a provider, and one
//! source alone never supports `TrustedProviderCrossChecked`.
//!
//! The config constructors draw a fresh random seed, so the enrolled
//! profile lasts as long as the process. An installation that persists its
//! profile must persist the seed too and set it before `connect`
//! (`oic_service_local_stack` keeps it in `evidence-keys.json`).

use oic_adapter_api::EvidenceSigner;
use oic_domain_types::*;
use rand_core::{OsRng, RngCore};

/// A fresh random Ed25519 secret for a config's `evidence_seed`.
pub fn random_seed() -> [u8; 32] {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    seed
}

/// The profile enrollment of a client's source: `failure_domain`, or the
/// source id when the config leaves it unset.
pub(crate) fn enrollment(source_id: &EvidenceSourceId, seed: [u8; 32], declared: EvidenceTrustLevel, failure_domain: &Option<String>) -> EnrolledEvidenceSource {
    let kind = if declared == EvidenceTrustLevel::ValidatingNode { EvidenceSourceKind::ValidatingNode } else { EvidenceSourceKind::Provider };
    let domain = failure_domain.clone().unwrap_or_else(|| source_id.to_string());
    EvidenceSigner::from_seed(source_id.clone(), seed).enrollment(kind, domain)
}

/// `bundle` with the source's attestation over its current content.
pub(crate) fn attest(source_id: &EvidenceSourceId, seed: [u8; 32], mut bundle: EvidenceBundle) -> OicResult<EvidenceBundle> {
    EvidenceSigner::from_seed(source_id.clone(), seed).attest(&mut bundle)?;
    Ok(bundle)
}
