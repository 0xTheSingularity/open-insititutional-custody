//! TEE attestation in the roster's build-measurement path (RFC 0001 §7.1,
//! RFC 0003 §3.3 `approved_build_hashes`, §12 D3).
//!
//! **Not audited; never use with real funds.** The Nitro verifier is tested
//! with documents signed by a test CA and with one real AWS sample
//! document, checked as of its own timestamp. No enclave has run this code,
//! and nothing here was exercised on Nitro hardware.
//!
//! A roster node with `required_attestation: Some(platform)` must present a
//! hardware attestation document from that platform whose measurement is one
//! of the node's `approved_build_hashes`. This crate gives the pieces a
//! relying party needs:
//!
//! - [`AttestationVerifier`]: checks a document's signatures up to a pinned
//!   root and returns what it attests ([`VerifiedAttestation`]). It applies
//!   no OIC policy.
//! - [`nitro::NitroVerifier`]: the AWS Nitro Enclaves implementation
//!   (COSE_Sign1 with ES384, X.509 chain to the AWS Nitro root).
//! - [`AttestationBinding`]: what a document's `user_data` must commit to, so
//!   one node's document cannot be replayed for another node or an older
//!   signer instance generation.
//! - [`require_attested_build`]: the check itself. It reads the requirement
//!   from the signed roster, verifies the document, refuses debug enclaves,
//!   and checks the measurement, the binding, the nonce and the age.
//!
//! # How to use it
//!
//! 1. Build the enclave image and read its PCR0, PCR1 and PCR2 (for example
//!    with `nitro-cli describe-eif`). Compute the approved build hash with
//!    [`nitro::nitro_measurement`] and have the admin quorum put it in the
//!    node's `approved_build_hashes`, with `required_attestation:
//!    Some(AttestationPlatform::AwsNitroEnclaves)`.
//! 2. Inside the enclave, request a document from the Nitro Secure Module
//!    with `user_data = AttestationBinding::for_node(&roster, &node_id)?.hash()?`
//!    (and a relying party's nonce, when it sent one). That request needs
//!    Nitro hardware and is not part of this crate.
//! 3. A relying party calls
//!    `require_attested_build(&roster, &node_id, &document, &NitroVerifier::aws_root_g1(), now, max_age, nonce)`
//!    and admits the node only when it returns `Ok`.
//!
//! What attestation proves is limited (RFC 0001 §7.1): it shows that a
//! measured image ran under the vendor's hardware assumptions when the
//! document was made. It does not show that the image is correct, and it
//! does not stop state rollback.

use oic_canonical_encoding::domain_hash;
use oic_domain_types::*;
use oic_membership::SignedRoster;
pub use oic_membership::AttestationPlatform;
use serde::Serialize;
use std::collections::BTreeMap;

#[cfg(feature = "fixtures")]
pub mod fixtures;
pub mod nitro;

/// Domain tag of a platform measurement hash, the value admins list in
/// `approved_build_hashes` (see [`nitro::nitro_measurement`]).
pub const MEASUREMENT_DOMAIN: &str = "OIC/TEE_MEASUREMENT/v1";
/// Domain tag of [`AttestationBinding::hash`], the document's `user_data`.
pub const BINDING_DOMAIN: &str = "OIC/TEE_BINDING/v1";
/// How far in the future a document's timestamp may be, in seconds, to
/// allow for clock skew between the enclave host and the relying party.
pub const MAX_FUTURE_SKEW_SECONDS: u64 = 30;

/// What a verified attestation document says, before any OIC policy check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedAttestation {
    /// The platform whose verifier accepted the document.
    pub platform: AttestationPlatform,
    /// The platform measurement as an OIC build hash, comparable with a
    /// roster's `approved_build_hashes`.
    pub measurement: Hash32,
    /// True when the platform reports a debug-mode enclave (Nitro: PCR0,
    /// PCR1 and PCR2 all zero). Debug enclaves can be inspected by their
    /// host, so [`require_attested_build`] always refuses them.
    pub debug: bool,
    /// When the document was made, in milliseconds since the Unix epoch.
    pub timestamp_ms: u64,
    /// The platform's identifier of the issuing module (Nitro: `module_id`).
    pub module_id: String,
    /// Every measurement register the document reports, by index.
    pub registers: BTreeMap<u8, Vec<u8>>,
    /// A public key the enclave asked to include, if any (for example to
    /// receive secrets encrypted to it).
    pub public_key: Option<Vec<u8>>,
    /// Application data the enclave asked to include; OIC requires
    /// [`AttestationBinding::hash`] here.
    pub user_data: Option<Vec<u8>>,
    /// A relying party's challenge the enclave asked to include, if any.
    pub nonce: Option<Vec<u8>>,
}

/// Checks the signatures of one platform's attestation documents.
///
/// How to implement it: `verify` must check the document's signature and
/// certificate chain up to a root the verifier pins (not one the document
/// supplies), at time `now`, and fail closed on any malformed or unexpected
/// field. It returns the attested values; it must not decide whether they
/// are approved, which is [`require_attested_build`]'s job.
pub trait AttestationVerifier: Send + Sync {
    /// The platform whose documents this verifier accepts.
    fn platform(&self) -> AttestationPlatform;
    /// Verify `document` as of `now`. Errors: `InvalidRequest` for a
    /// malformed document, `InvalidSignature` for a chain or signature that
    /// does not verify, `StaleEvidence` for a certificate outside its
    /// validity period.
    fn verify(&self, document: &[u8], now: UnixSeconds) -> OicResult<VerifiedAttestation>;
}

/// What an attestation document's `user_data` commits to: the node's roster
/// identity and its current signer instance generation.
///
/// A document made for one node, one transport key, or one generation does
/// not satisfy another. Build it with [`AttestationBinding::for_node`] and
/// put [`AttestationBinding::hash`] (32 bytes) in the document's `user_data`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AttestationBinding {
    /// The roster's institution.
    pub institution_id: InstitutionId,
    /// The roster's environment.
    pub environment_id: EnvironmentId,
    /// The attested node.
    pub node_id: NodeId,
    /// The node's roster `signer_instance_generation`; a replacement
    /// instance needs a new document.
    pub signer_instance_generation: Epoch,
    /// The node's roster transport key, so the document names the network
    /// identity peers authenticate.
    pub transport_key: PublicKey,
}

impl AttestationBinding {
    /// The binding of `node_id` as `roster` lists it. `PeerNotAdmitted`
    /// when the roster does not list the node.
    pub fn for_node(roster: &SignedRoster, node_id: &NodeId) -> OicResult<Self> {
        let node = roster.node(node_id).ok_or_else(|| OicError::new(ErrorCode::PeerNotAdmitted, "node is not in the roster"))?;
        Ok(Self {
            institution_id: roster.body.institution_id.clone(),
            environment_id: roster.body.environment_id.clone(),
            node_id: node.node_id.clone(),
            signer_instance_generation: node.signer_instance_generation,
            transport_key: node.transport_key.clone(),
        })
    }

    /// `domain_hash(BINDING_DOMAIN, self)`: the 32 bytes that go in the
    /// document's `user_data`.
    pub fn hash(&self) -> OicResult<Hash32> {
        domain_hash(BINDING_DOMAIN, self)
    }
}

/// The outcome of a passed [`require_attested_build`]: which approved build
/// the node runs, on which platform, as of when.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestedBuild {
    /// The admitted node.
    pub node_id: NodeId,
    /// The platform the roster required and the document came from.
    pub platform: AttestationPlatform,
    /// The matched entry of the node's `approved_build_hashes`.
    pub build_hash: Hash32,
    /// When the document was made, in milliseconds since the Unix epoch.
    pub timestamp_ms: u64,
}

fn not_admitted(why: &str) -> OicError {
    OicError::new(ErrorCode::PeerNotAdmitted, format!("attestation refused: {why}"))
}

/// Require that `node_id` presents an attestation of an approved build.
///
/// `roster` must be already validated (`oic_membership::validate_roster`).
/// The check passes only when all of these hold:
///
/// 1. The roster lists the node with `required_attestation` set, and
///    `verifier` is for that platform (else `UnsupportedCapability`).
/// 2. `verifier.verify(document, now)` succeeds.
/// 3. The enclave is not in debug mode.
/// 4. Its measurement is one of the node's `approved_build_hashes`.
/// 5. Its `user_data` is exactly [`AttestationBinding::for_node`]'s hash.
/// 6. When `nonce` is `Some`, the document carries exactly that nonce.
/// 7. Its timestamp is at most `max_age_seconds` old and at most
///    [`MAX_FUTURE_SKEW_SECONDS`] in the future.
///
/// Policy failures (3 to 7) return `PeerNotAdmitted`; verification failures
/// return the verifier's error.
pub fn require_attested_build(
    roster: &SignedRoster,
    node_id: &NodeId,
    document: &[u8],
    verifier: &dyn AttestationVerifier,
    now: UnixSeconds,
    max_age_seconds: u64,
    nonce: Option<&[u8]>,
) -> OicResult<AttestedBuild> {
    let node = roster.node(node_id).ok_or_else(|| not_admitted("node is not in the roster"))?;
    let platform = node.required_attestation.ok_or_else(|| OicError::unsupported("the roster does not require attestation of this node"))?;
    if verifier.platform() != platform {
        return Err(OicError::unsupported(format!("the roster requires {platform:?} attestation; this verifier checks {:?}", verifier.platform())));
    }
    let attested = verifier.verify(document, now)?;
    if attested.debug {
        return Err(not_admitted("the enclave runs in debug mode"));
    }
    if !node.approved_build_hashes.contains(&attested.measurement) {
        return Err(not_admitted("the measurement is not an approved build of this node"));
    }
    let binding = AttestationBinding::for_node(roster, node_id)?.hash()?;
    if attested.user_data.as_deref() != Some(binding.as_ref()) {
        return Err(not_admitted("user_data does not bind this node, transport key and generation"));
    }
    if let Some(nonce) = nonce {
        if attested.nonce.as_deref() != Some(nonce) {
            return Err(not_admitted("the nonce does not match"));
        }
    }
    let issued = attested.timestamp_ms / 1000;
    if issued > now.0.saturating_add(MAX_FUTURE_SKEW_SECONDS) {
        return Err(not_admitted("the document is dated in the future"));
    }
    if now.0.saturating_sub(issued) > max_age_seconds {
        return Err(not_admitted("the document is older than the allowed age"));
    }
    Ok(AttestedBuild { node_id: node_id.clone(), platform, build_hash: attested.measurement, timestamp_ms: attested.timestamp_ms })
}
