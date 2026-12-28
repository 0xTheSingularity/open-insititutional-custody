//! The signer trust configuration administrators sign (RFC 0001 §4.2). The
//! signers' checks and ordering are in `oic_signer`'s `trust` module, which
//! re-exports this; it lives here so a signing page can rebuild its hash.

use oic_adapter_api::ChainProfile;
use oic_canonical_encoding::domain_hash;
use oic_domain_types::*;
use oic_policy_kernel::ApproverCredential;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use ed25519_dalek::VerifyingKey;

/// Who a signer takes administrative acts, receipts and approvals from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignerGovernance {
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
    /// Authority key and approvers.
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
    /// Signatures over [`signer_trust_hash`] by a quorum of the
    /// `AdminRoster` in force.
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

/// `SHA256("OIC/SIGNER_TRUST/v3" || CanonicalEncode(SignerTrustConfigUnsigned))`.
pub fn signer_trust_hash(c: &SignerTrustConfig) -> OicResult<Hash32> {
    domain_hash(domains::SIGNER_TRUST, &SignerTrustConfigUnsigned::from(c))
}
