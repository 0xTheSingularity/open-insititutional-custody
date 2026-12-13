//! # oic-golden-vectors
//!
//! Golden vectors and conformance machinery for the OIC authorization
//! protocol v1 (`spec/protocol-v1.md`, RFC 0001 §3.2 and §19 item 7,
//! RFC 0002 §3).
//!
//! * `vectors/*.json` hold the vectors. Each domain-object file is a JSON
//!   list of [`DomainVector`]; the `native-*.json` files (EVM, Solana,
//!   Bitcoin, XRPL, Cosmos, Sui, Aptos) are lists of [`NativeVector`].
//! * `schemas/protocol-v1.json` is the public JSON Schema of the producer
//!   inputs ([`schemas_dir`]).
//! * [`compute`] re-derives a domain vector's canonical bytes, hash, and
//!   derived identifier from its `input` JSON by calling the *real*
//!   producer function of the workspace (for example
//!   `oic_policy_kernel::intent_hash` or `oic_signer::envelope_body_hash`).
//! * [`decode`] strictly decodes canonical bytes back into the encoded Rust
//!   type and returns its JSON form, which must equal
//!   [`Computed::encoded_json`].
//!
//! The vector generator and the conformance tests live in `tests/`; the
//! generator only writes files when `OIC_REGENERATE_VECTORS=1`.
//!
//! # How to use it
//!
//! To check the committed vectors: `cargo test -p oic-golden-vectors`. The
//! tests fail when a file differs from what the generator produces today,
//! when a domain tag has no vectors, or when a re-encoding, hash, decode,
//! signature, or differential check disagrees.
//!
//! To regenerate after an intended protocol change:
//! `OIC_REGENERATE_VECTORS=1 cargo test -p oic-golden-vectors --test generate`,
//! then review the diff under `vectors/`.
//!
//! To check another implementation, read a vector file into
//! `Vec<DomainVector>` and compare your encoder's bytes and
//! `SHA-256(domain || bytes)` with `canonical_cbor_hex` and `hash_hex`. From
//! Rust, [`compute`] and [`decode`] do the same with the workspace producers;
//! both return `InvalidRequest` for an unknown domain, type, or malformed
//! input.

use oic_adapter_api::ChainProfile;
use oic_authorization_state::{AuthorityEvent, AuthorityState, CheckpointBody, FreezeProposal, UnfreezeProposal};
use oic_canonical_encoding::{canonical_bytes, domain_hash, from_canonical_bytes};
use oic_domain_types::*;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Directory holding the vector files: `<crate>/vectors`, resolved at
/// compile time, so tests can read it from any working directory.
pub fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors")
}

/// Directory holding the JSON Schema documents (`protocol-v1.json`);
/// `tests/schema_conformance.rs` validates committed vectors against it.
pub fn schemas_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("schemas")
}

/// Domain tags defined outside `oic_domain_types::domains`, in the crates
/// that own them (`authority_domains`, `audit_domains`).
pub mod local_domains {
    pub use oic_audit::audit_domains::{AUDIT_CHECKPOINT, AUDIT_EVENT_ID, AUDIT_OBJECT, AUTHORITY_EVENT};
    pub use oic_authorization_state::authority_domains::{AUTHORITY_CHECKPOINT, AUTHORITY_ID, AUTHORITY_STATE};
}

/// File name (without directory) of the vector file for a domain tag:
/// `"OIC/AUTHORITY_RECEIPT/v1"` → `"authority_receipt.json"`. The version
/// suffix is stripped whatever its number, so a bumped domain (for example
/// `OIC/AUTHORIZATION/v2`) keeps its established file name; one file holds
/// vectors for the current version of its domain only.
pub fn file_name_for_domain(domain: &str) -> String {
    let middle = domain
        .strip_prefix("OIC/")
        .map(|s| match s.rsplit_once("/v") {
            Some((name, version))
                if !version.is_empty() && version.bytes().all(|b| b.is_ascii_digit()) =>
            {
                name
            }
            _ => s,
        })
        .unwrap_or(domain);
    format!("{}.json", middle.to_ascii_lowercase())
}

/// An Ed25519 signature that the producing component makes over the
/// vector's 32-byte `hash_hex` (never over the canonical bytes).
///
/// Verify it with `verify_strict` over the hash bytes, as
/// `ed25519_signatures_cover_the_hash` in `tests/conformance.rs` does.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ed25519OverHash {
    /// Hex of the 32-byte Ed25519 public key.
    pub public_key_hex: String,
    /// Hex of the 64-byte signature over the vector's hash.
    pub signature_hex: String,
}

/// One domain-separated commitment vector, as stored in a domain-object
/// file.
///
/// To check an implementation, encode `input` (or its signed view named by
/// `encoded_type`) canonically and compare with `canonical_cbor_hex`, then
/// compare `SHA-256(domain || bytes)` with `hash_hex`. Build new vectors
/// with [`make_vector`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainVector {
    /// Unique, descriptive vector name within its file.
    pub name: String,
    /// The domain-separation tag; `hash = SHA256(domain || canonical_cbor)`.
    pub domain: String,
    /// Rust type of `input` (its serde JSON form).
    #[serde(rename = "type")]
    pub type_name: String,
    /// Rust type that is canonically encoded. Differs from `type` for
    /// signed views that omit fields (`PolicyBundleUnsigned`, ...).
    pub encoded_type: String,
    /// The workspace function whose output `hash_hex` is.
    pub producer: String,
    /// The object, in the serde JSON form of `type`.
    pub input: Value,
    /// Hex of the canonical CBOR encoding of the encoded type.
    pub canonical_cbor_hex: String,
    /// Hex of `SHA-256(domain || canonical_cbor)`.
    pub hash_hex: String,
    /// Identifier derived from the hash, where the protocol derives one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub derived_id: Option<String>,
    /// A real signature over `hash_hex`, for objects the protocol signs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ed25519: Option<Ed25519OverHash>,
}

/// One native signing-payload vector, as stored in a `native-*.json` file.
///
/// To check an adapter, derive the signing payload from
/// `native_unsigned_bytes_hex` under `chain_profile` and compare it with
/// `signing_payload` and its canonical encoding. The conformance tests also
/// compare against the reference library named in `differential`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeVector {
    /// Unique, descriptive vector name within its file.
    pub name: String,
    /// Adapter id from the adapter manifest, such as `evm`.
    pub adapter_id: String,
    /// Adapter version from the manifest; a change fails conformance.
    pub adapter_version: String,
    /// Hex of the adapter's verifier build hash.
    pub verifier_build_hash_hex: String,
    /// Chain profile the payload was produced under.
    pub chain_profile: Value,
    /// Structured description of the unsigned transaction / message.
    pub input: Value,
    /// Hex of the unsigned transaction or message bytes.
    pub native_unsigned_bytes_hex: String,
    /// `NativeSigningPayload` JSON exactly as the adapter derived it.
    pub signing_payload: Value,
    /// Hex of the canonical CBOR encoding of `signing_payload`.
    pub signing_payload_canonical_cbor_hex: String,
    /// Independent implementation the payload is cross-checked against.
    pub differential: String,
}

/// One super wallet derivation vector (`vectors/super-wallet.json`; not
/// audited; never use with real funds).
///
/// Use: an independent implementation of the super wallet user share
/// derives, from `canonical_address` and `share_secret_hex`, every other
/// field and compares hex strings. The conformance test
/// `super_wallet_vectors_match_an_independent_derivation` does this with
/// SHA-256, SHA-512 and curve25519 arithmetic only, and the generator
/// builds the file with the real `oic-crypto-provider` and
/// `oic-crypto-provider-frost-ed25519` functions. Scalars are 32-byte
/// little-endian; points are compressed Edwards-Y; `H_c(tag, fields)` is
/// `SHA-512(lp(tag) || lp("ed25519") || lp(field)...)` reduced mod the group
/// order, with `lp` a 4-byte big-endian length prefix.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuperWalletVector {
    /// Unique name of the case within the file.
    pub name: String,
    /// The enrollment wallet `W`'s canonical address (EVM lowercase `0x`
    /// hex, Solana base58).
    pub canonical_address: String,
    /// `passkey-prf` (32-byte PRF output) or `wallet-signature` (the
    /// deterministic signature of the enrollment message).
    pub share_source: String,
    /// The share secret `s` the source produced, hex.
    pub share_secret_hex: String,
    /// `SHA-256("SW/root/v1" || canonical_address)`.
    pub root_id_hex: String,
    /// `SHA-256("SW/prf/v1" || root_id)`.
    pub prf_salt_hex: String,
    /// `a_u = H_c("SW/share/v1", root_id, share_secret)`.
    pub a_u_hex: String,
    /// `A_u = a_u*G`.
    pub user_point_hex: String,
    /// `tau_u = H_c("SW/tweak/v1", root_id)`.
    pub tau_u_hex: String,
    /// `tau_u*G`.
    pub tau_point_hex: String,
    /// An example network key `X_net` (a fixed test point).
    pub network_key_hex: String,
    /// `X_u = A_u + X_net + tau_u*G`, the user's address key.
    pub address_key_hex: String,
}

/// One identity-signed FROST signature share (`vectors/frost-signed-share.json`;
/// not audited; never use with real funds). Gap 0001-15, item 4b.
///
/// Use: an independent implementation computes `statement_hex` as
/// `SHA-256(domain || CanonicalEncode({backend_id, session_id, key_id,
/// key_epoch, from, to: null, round: 2, message_hash: SHA-256(share)}))`
/// with `domain = "OIC/FROST_SIGNED_SHARE/v1"` (the canonical encoding and
/// `domain_hash` of `spec/`), checks `signature_hex` over it with Ed25519
/// `verify_strict` under `identity_public_key_hex`, and rebuilds
/// `envelope_hex = CanonicalEncode({message: share, signature})`. The
/// conformance test `frost_signed_share_vectors_match_an_independent_derivation`
/// does so, and the generator builds the file with the provider's own
/// `signed_share::sign_share`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedShareVector {
    /// Unique name of the case within the file.
    pub name: String,
    /// Backend id bound into the statement.
    pub backend_id: String,
    /// The sender's Ed25519 identity public key, hex.
    pub identity_public_key_hex: String,
    pub session_id: String,
    pub key_id: String,
    pub key_epoch: u64,
    /// The sending participant.
    pub from: String,
    /// The 32-byte FROST signature share being signed, hex.
    pub share_hex: String,
    /// The hash the identity key signs, hex.
    pub statement_hex: String,
    /// Ed25519 signature over the statement, hex.
    pub signature_hex: String,
    /// The signed share as released: canonical CBOR, hex.
    pub envelope_hex: String,
}

/// Re-derived content of a domain vector, returned by [`compute`]. Compare
/// each field with the matching [`DomainVector`] field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Computed {
    /// Canonical CBOR bytes of the encoded type.
    pub canonical: Vec<u8>,
    /// The producer's hash of the input.
    pub hash: Hash32,
    /// Identifier derived from the hash, where the protocol derives one.
    pub derived_id: Option<String>,
    /// JSON form of the encoded value; [`decode`] of `canonical` must equal it.
    pub encoded_json: Value,
    /// Name of the producing function.
    pub producer: &'static str,
    /// Name of the canonically encoded type; pass it to [`decode`].
    pub encoded_type: &'static str,
}

/// Every field of [`PolicyBundle`] except `administrative_signatures`
/// (owned mirror of `oic_policy_kernel::PolicyBundleUnsigned`). [`decode`]
/// returns this form for `PolicyBundleUnsigned`; fields match the kernel's
/// signed view one for one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyBundleUnsignedOwned {
    pub policy_id: PolicyId,
    pub policy_epoch: Epoch,
    pub institution_id: InstitutionId,
    pub environment_id: EnvironmentId,
    pub rules: Vec<PolicyRule>,
    pub denied_destinations: Vec<DestinationId>,
    pub denied_assets: Vec<AssetId>,
    pub max_evidence_age_seconds: u64,
    pub allowlist_version: u32,
    pub activation_epoch: Epoch,
    /// Omitted when zero, as in the kernel's signed view.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub privilege_expansion_delay_seconds: u64,
    /// Omitted when empty, as in the kernel's signed view.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub screening: Vec<VaultScreening>,
}

fn is_zero(v: &u64) -> bool {
    *v == 0
}

/// Every field of [`CounterpartyDestination`] except
/// `administrative_signatures` (owned mirror of `oic_policy_kernel::DestinationUnsigned`).
/// [`decode`] returns this form for `DestinationUnsigned`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DestinationUnsignedOwned {
    pub destination_id: DestinationId,
    pub version: u32,
    pub network_id: NetworkId,
    pub address: Bytes,
    pub address_display: String,
    pub display_name: String,
    pub allowed_assets: Vec<AssetId>,
    pub verification_evidence: String,
    pub activation_epoch: Epoch,
}

/// Every field of `oic_signer::SignerTrustConfig` except
/// `administrative_signatures` (owned mirror of
/// `oic_signer::SignerTrustConfigUnsigned`). [`decode`] returns this form
/// for `SignerTrustConfigUnsigned`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignerTrustConfigUnsignedOwned {
    pub institution_id: InstitutionId,
    pub environment_id: EnvironmentId,
    pub config_epoch: Epoch,
    pub previous_config_hash: Option<Hash32>,
    pub governance: oic_signer::SignerGovernance,
    pub accepted_verifier_builds: BTreeMap<AdapterId, std::collections::BTreeSet<Hash32>>,
    pub chain_profiles: Vec<ChainProfile>,
    pub privilege_expansion_delay_seconds: u64,
}

fn signer_trust_view(c: &oic_signer::SignerTrustConfig) -> SignerTrustConfigUnsignedOwned {
    SignerTrustConfigUnsignedOwned {
        institution_id: c.institution_id.clone(),
        environment_id: c.environment_id.clone(),
        config_epoch: c.config_epoch,
        previous_config_hash: c.previous_config_hash,
        governance: c.governance.clone(),
        accepted_verifier_builds: c.accepted_verifier_builds.clone(),
        chain_profiles: c.chain_profiles.clone(),
        privilege_expansion_delay_seconds: c.privilege_expansion_delay_seconds,
    }
}

/// Every field of `oic_policy_kernel::AdminRoster` except
/// `administrative_signatures` (owned mirror of
/// `oic_policy_kernel::AdminRosterUnsigned`). [`decode`] returns this form
/// for `AdminRosterUnsigned`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminRosterUnsignedOwned {
    pub institution_id: InstitutionId,
    pub environment_id: EnvironmentId,
    pub roster_epoch: Epoch,
    pub previous_roster_hash: Option<Hash32>,
    pub admin_keys: Vec<(CredentialId, ed25519_dalek::VerifyingKey)>,
    pub admin_quorum: u8,
}

fn admin_roster_view(r: &oic_policy_kernel::AdminRoster) -> AdminRosterUnsignedOwned {
    AdminRosterUnsignedOwned {
        institution_id: r.institution_id.clone(),
        environment_id: r.environment_id.clone(),
        roster_epoch: r.roster_epoch,
        previous_roster_hash: r.previous_roster_hash,
        admin_keys: r.admin_keys.clone(),
        admin_quorum: r.admin_quorum,
    }
}

/// Owned mirror of `oic_policy_kernel::PreviewCommitment`, the preimage of
/// the preview hash. [`decode`] returns this form for `PreviewCommitment`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreviewCommitmentOwned {
    pub candidate_id: CandidateId,
    pub candidate_revision: u32,
    pub decoded_operation_hash: Hash32,
    pub evidence_bundle_hash: Hash32,
}

/// Every field of [`AuditEventBody`] except `event_id` (owned mirror of the
/// private `EventIdPreimage` in `oic-audit`). [`decode`] returns this form
/// for `AuditEventIdPreimage`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEventIdPreimageOwned {
    pub sequence: u64,
    pub previous_event_hash: Hash32,
    pub at: UnixSeconds,
    pub actor: String,
    pub action: String,
    pub object_commitments: BTreeMap<String, Hash32>,
    pub policy_epoch: Epoch,
    pub detail: String,
}

/// `(prefix, parts)` preimage of an authority-assigned identifier.
pub type ReservationIdPreimage = (String, (OperationFamilyId, CandidateId, u32));
/// `(prefix, intent_id)` preimage of an operation family id.
pub type FamilyIdPreimage = (String, IntentId);
/// `(prefix, reservation_id)` preimage of an issuance id.
pub type IssuanceIdPreimage = (String, ReservationId);
/// `("session-abort", session_id)` preimage of the signer abort sentinel.
pub type SessionAbortPreimage = (String, SigningSessionId);
/// `(kind, id)` preimage of an audit object commitment.
pub type AuditObjectPreimage = (String, String);

fn json_err(e: serde_json::Error) -> OicError {
    OicError::invalid_request(format!("vector input JSON: {e}"))
}

fn parse<T: DeserializeOwned>(input: &Value) -> OicResult<T> {
    serde_json::from_value(input.clone()).map_err(json_err)
}

fn to_json<T: Serialize>(v: &T) -> OicResult<Value> {
    serde_json::to_value(v).map_err(json_err)
}

/// `"<prefix>-" || hex(hash[..16])`, the authority and audit identifier form.
/// Use it to check a vector's `derived_id` from its `hash_hex`.
pub fn id_from_hash(prefix: &str, h: &Hash32) -> String {
    format!("{prefix}-{}", hex::encode(&h.0[..16]))
}

/// The signer's fence key id for a participant:
/// `"oic-signer-fence/" || hex(hash)[..32]`.
pub fn fence_key_from_hash(h: &Hash32) -> String {
    format!("oic-signer-fence/{}", &h.to_hex()[..32])
}

/// `SHA256(tag || CanonicalEncode(o))` for tags without a dedicated producer.
fn generic<T: Serialize>(tag: &'static str) -> impl FnOnce(&T) -> OicResult<Hash32> {
    move |o| domain_hash(tag, o)
}

struct Out {
    canonical: Vec<u8>,
    hash: Hash32,
    encoded_json: Value,
}

/// Encode `obj` itself and hash it with `producer`.
fn whole<T: Serialize>(obj: &T, producer: impl FnOnce(&T) -> OicResult<Hash32>) -> OicResult<Out> {
    Ok(Out { canonical: canonical_bytes(obj)?, hash: producer(obj)?, encoded_json: to_json(obj)? })
}

/// Encode a signed view `view` of the input and hash the input with `producer`.
fn view<T, V: Serialize>(obj: &T, view: &V, producer: impl FnOnce(&T) -> OicResult<Hash32>) -> OicResult<Out> {
    Ok(Out { canonical: canonical_bytes(view)?, hash: producer(obj)?, encoded_json: to_json(view)? })
}

fn policy_view(b: &PolicyBundle) -> PolicyBundleUnsignedOwned {
    PolicyBundleUnsignedOwned {
        policy_id: b.policy_id.clone(),
        policy_epoch: b.policy_epoch,
        institution_id: b.institution_id.clone(),
        environment_id: b.environment_id.clone(),
        rules: b.rules.clone(),
        denied_destinations: b.denied_destinations.clone(),
        denied_assets: b.denied_assets.clone(),
        max_evidence_age_seconds: b.max_evidence_age_seconds,
        allowlist_version: b.allowlist_version,
        activation_epoch: b.activation_epoch,
        privilege_expansion_delay_seconds: b.privilege_expansion_delay_seconds,
        screening: b.screening.clone(),
    }
}

fn destination_view(d: &CounterpartyDestination) -> DestinationUnsignedOwned {
    DestinationUnsignedOwned {
        destination_id: d.destination_id.clone(),
        version: d.version,
        network_id: d.network_id.clone(),
        address: d.address.clone(),
        address_display: d.address_display.clone(),
        display_name: d.display_name.clone(),
        allowed_assets: d.allowed_assets.clone(),
        verification_evidence: d.verification_evidence.clone(),
        activation_epoch: d.activation_epoch,
    }
}

fn event_id_view(b: &AuditEventBody) -> AuditEventIdPreimageOwned {
    AuditEventIdPreimageOwned {
        sequence: b.sequence,
        previous_event_hash: b.previous_event_hash,
        at: b.at,
        actor: b.actor.clone(),
        action: b.action.clone(),
        object_commitments: b.object_commitments.clone(),
        policy_epoch: b.policy_epoch,
        detail: b.detail.clone(),
    }
}

/// Re-derive canonical bytes, hash, and derived identifier of a vector
/// from `(domain, type, input)` with the workspace's producer function.
/// Also checks that every borrowed signed view (`PolicyBundleUnsigned`,
/// `DestinationUnsigned`, `PreviewCommitment`) and its owned mirror encode
/// identically, and that the producer hash equals the generic
/// `SHA256(domain || canonical)`.
///
/// How to call it: pass a vector's `domain`, `type`, and `input`, then
/// compare the result with `canonical_cbor_hex`, `hash_hex`, and
/// `derived_id`. An unknown `(domain, type)` pair or input JSON that does not
/// parse as `type` is `InvalidRequest`; a mirror that encodes differently
/// from its borrowed view or a producer hash that differs from the generic
/// hash is an error. `domain_vectors_reencode_to_the_recorded_bytes_and_hashes`
/// in `tests/conformance.rs` runs it over every committed vector.
pub fn compute(domain: &str, type_name: &str, input: &Value) -> OicResult<Computed> {
    use local_domains as l;
    use oic_domain_types::domains as d;
    let mut derived_id = None;
    let (out, producer, encoded_type): (Out, &'static str, &'static str) = match (domain, type_name) {
        (d::AUTHORIZATION, "AuthorizationEnvelopeBody") => {
            (whole(&parse::<AuthorizationEnvelopeBody>(input)?, oic_signer::envelope_body_hash)?, "oic_signer::envelope_body_hash", "AuthorizationEnvelopeBody")
        }
        (d::INTENT, "Intent") => (whole(&parse::<Intent>(input)?, oic_policy_kernel::intent_hash)?, "oic_policy_kernel::intent_hash", "Intent"),
        (d::CANDIDATE, "Candidate") => (
            whole(&parse::<Candidate>(input)?, |o| domain_hash(d::CANDIDATE, o))?,
            "oic_canonical_encoding::domain_hash (no dedicated producer)",
            "Candidate",
        ),
        (d::DECODED_OPERATION, "DecodedOperation") => {
            (whole(&parse::<DecodedOperation>(input)?, oic_adapter_api::decoded_operation_hash)?, "oic_adapter_api::decoded_operation_hash", "DecodedOperation")
        }
        (d::EVIDENCE, "EvidenceBundle") => (whole(&parse::<EvidenceBundle>(input)?, oic_adapter_api::evidence_hash)?, "oic_adapter_api::evidence_hash", "EvidenceBundle"),
        (d::POLICY, "PolicyBundle") => {
            let b: PolicyBundle = parse(input)?;
            let borrowed = canonical_bytes(&oic_policy_kernel::PolicyBundleUnsigned::from(&b))?;
            let out = view(&b, &policy_view(&b), oic_policy_kernel::policy_hash)?;
            ensure_eq(&borrowed, &out.canonical, "PolicyBundleUnsigned mirror")?;
            (out, "oic_policy_kernel::policy_hash", "PolicyBundleUnsigned")
        }
        (d::APPROVAL, "ApprovalGrantBody") => {
            (whole(&parse::<ApprovalGrantBody>(input)?, oic_approval_verifier::grant_signing_hash)?, "oic_approval_verifier::grant_signing_hash", "ApprovalGrantBody")
        }
        (d::PREVIEW, "PreviewCommitment") => {
            let p: PreviewCommitmentOwned = parse(input)?;
            let borrowed = canonical_bytes(&oic_policy_kernel::PreviewCommitment {
                candidate_id: &p.candidate_id,
                candidate_revision: p.candidate_revision,
                decoded_operation_hash: p.decoded_operation_hash,
                evidence_bundle_hash: p.evidence_bundle_hash,
            })?;
            let out = whole(&p, |p| Ok(oic_policy_kernel::preview_hash(&p.candidate_id, p.candidate_revision, p.decoded_operation_hash, p.evidence_bundle_hash)))?;
            ensure_eq(&borrowed, &out.canonical, "PreviewCommitment mirror")?;
            (out, "oic_policy_kernel::preview_hash", "PreviewCommitment")
        }
        (d::AUTHORITY_RECEIPT, "AuthorityReceiptBody") => {
            (whole(&parse::<AuthorityReceiptBody>(input)?, oic_authorization_state::receipt_hash)?, "oic_authorization_state::receipt_hash", "AuthorityReceiptBody")
        }
        (d::RESOURCE_CLAIMS, "ResourceClaims") => {
            (whole(&parse::<ResourceClaims>(input)?, oic_authorization_state::claims_hash)?, "oic_authorization_state::claims_hash", "ResourceClaims")
        }
        (d::CHAIN_PROFILE, "ChainProfile") => (whole(&parse::<ChainProfile>(input)?, ChainProfile::hash)?, "oic_adapter_api::ChainProfile::hash", "ChainProfile"),
        (d::AUDIT, "AuditEventBody") => (whole(&parse::<AuditEventBody>(input)?, oic_audit::event_hash)?, "oic_audit::event_hash", "AuditEventBody"),
        (d::KEY_DESCRIPTOR, "KeyDescriptor") => {
            (whole(&parse::<KeyDescriptor>(input)?, generic(d::KEY_DESCRIPTOR))?, "oic_canonical_encoding::domain_hash (no dedicated producer)", "KeyDescriptor")
        }
        (d::PUBLIC_KEY, "PublicKey") => (whole(&parse::<PublicKey>(input)?, oic_signer::public_key_hash)?, "oic_signer::public_key_hash", "PublicKey"),
        (d::CONFIG_PROPOSAL, "FreezeProposal") => (whole(&parse::<FreezeProposal>(input)?, FreezeProposal::hash)?, "oic_authorization_state::FreezeProposal::hash", "FreezeProposal"),
        (d::CONFIG_PROPOSAL, "UnfreezeProposal") => {
            (whole(&parse::<UnfreezeProposal>(input)?, UnfreezeProposal::hash)?, "oic_authorization_state::UnfreezeProposal::hash", "UnfreezeProposal")
        }
        (d::DESTINATION, "CounterpartyDestination") => {
            let dst: CounterpartyDestination = parse(input)?;
            let borrowed = canonical_bytes(&oic_policy_kernel::DestinationUnsigned::from(&dst))?;
            let out = view(&dst, &destination_view(&dst), oic_policy_kernel::destination_hash)?;
            ensure_eq(&borrowed, &out.canonical, "DestinationUnsigned mirror")?;
            (out, "oic_policy_kernel::destination_hash", "DestinationUnsigned")
        }
        (d::SIGNER_TRUST, "SignerTrustConfig") => {
            let c: oic_signer::SignerTrustConfig = parse(input)?;
            let borrowed = canonical_bytes(&oic_signer::SignerTrustConfigUnsigned::from(&c))?;
            let out = view(&c, &signer_trust_view(&c), oic_signer::signer_trust_hash)?;
            ensure_eq(&borrowed, &out.canonical, "SignerTrustConfigUnsigned mirror")?;
            (out, "oic_signer::signer_trust_hash", "SignerTrustConfigUnsigned")
        }
        (d::ADMIN_ROSTER, "AdminRoster") => {
            let r: oic_policy_kernel::AdminRoster = parse(input)?;
            let borrowed = canonical_bytes(&oic_policy_kernel::AdminRosterUnsigned::from(&r))?;
            let out = view(&r, &admin_roster_view(&r), oic_policy_kernel::admin_roster_hash)?;
            ensure_eq(&borrowed, &out.canonical, "AdminRosterUnsigned mirror")?;
            (out, "oic_policy_kernel::admin_roster_hash", "AdminRosterUnsigned")
        }
        (d::JOURNAL, "JournalEntryBody") => {
            (whole(&parse::<JournalEntryBody>(input)?, generic(d::JOURNAL))?, "oic_canonical_encoding::domain_hash (no dedicated producer)", "JournalEntryBody")
        }
        (d::OBSERVED_MOVEMENT, "ObservedMovement") => (
            whole(&parse::<ObservedMovement>(input)?, generic(d::OBSERVED_MOVEMENT))?,
            "oic_canonical_encoding::domain_hash (no dedicated producer)",
            "ObservedMovement",
        ),
        (d::RECONCILIATION, "ReconciliationCheckpointBody") => (
            whole(&parse::<ReconciliationCheckpointBody>(input)?, generic(d::RECONCILIATION))?,
            "oic_canonical_encoding::domain_hash (no dedicated producer)",
            "ReconciliationCheckpointBody",
        ),
        (d::WORKFLOW_TRIGGER, "WorkflowTrigger") => (
            whole(&parse::<WorkflowTrigger>(input)?, generic(d::WORKFLOW_TRIGGER))?,
            "oic_canonical_encoding::domain_hash (no dedicated producer)",
            "WorkflowTrigger",
        ),
        (d::WEBHOOK, "LifecycleEventBody") => (
            whole(&parse::<LifecycleEventBody>(input)?, generic(d::WEBHOOK))?,
            "oic_canonical_encoding::domain_hash (no dedicated producer)",
            "LifecycleEventBody",
        ),
        (d::SIGNER_FENCE, "ParticipantId") => {
            let out = whole(&parse::<ParticipantId>(input)?, generic(d::SIGNER_FENCE))?;
            derived_id = Some(fence_key_from_hash(&out.hash));
            (out, "oic_signer (private fence_key)", "ParticipantId")
        }
        (d::SIGNER_FENCE, "SessionAbortPreimage") => {
            (whole(&parse::<SessionAbortPreimage>(input)?, generic(d::SIGNER_FENCE))?, "oic_signer (private abort_sentinel)", "SessionAbortPreimage")
        }
        (l::AUTHORITY_ID, "ReservationIdPreimage") => {
            let p: ReservationIdPreimage = parse(input)?;
            let out = whole(&p, generic(l::AUTHORITY_ID))?;
            let id = id_from_hash(&p.0, &out.hash);
            let real = oic_authorization_state::reservation_id_for(&p.1 .0, &p.1 .1, p.1 .2)?;
            ensure_eq(id.as_bytes(), real.as_str().as_bytes(), "reservation_id_for")?;
            derived_id = Some(id);
            (out, "oic_authorization_state::reservation_id_for", "ReservationIdPreimage")
        }
        (l::AUTHORITY_ID, "FamilyIdPreimage") => {
            let p: FamilyIdPreimage = parse(input)?;
            let out = whole(&p, generic(l::AUTHORITY_ID))?;
            let id = id_from_hash(&p.0, &out.hash);
            let real = oic_authorization_state::family_id_for(&p.1)?;
            ensure_eq(id.as_bytes(), real.as_str().as_bytes(), "family_id_for")?;
            derived_id = Some(id);
            (out, "oic_authorization_state::family_id_for", "FamilyIdPreimage")
        }
        (l::AUTHORITY_ID, "IssuanceIdPreimage") => {
            let p: IssuanceIdPreimage = parse(input)?;
            let out = whole(&p, generic(l::AUTHORITY_ID))?;
            derived_id = Some(id_from_hash(&p.0, &out.hash));
            (out, "oic_authorization_state (private issuance_id_for)", "IssuanceIdPreimage")
        }
        (l::AUTHORITY_STATE, "AuthorityState") => {
            (whole(&parse::<AuthorityState>(input)?, oic_authorization_state::state_hash)?, "oic_authorization_state::state_hash", "AuthorityState")
        }
        (l::AUTHORITY_CHECKPOINT, "CheckpointBody") => {
            (whole(&parse::<CheckpointBody>(input)?, oic_authorization_state::checkpoint_hash)?, "oic_authorization_state::checkpoint_hash", "CheckpointBody")
        }
        (l::AUDIT_EVENT_ID, "AuditEventBody") => {
            let b: AuditEventBody = parse(input)?;
            let out = view(&b, &event_id_view(&b), |v| domain_hash(l::AUDIT_EVENT_ID, &event_id_view(v)))?;
            let id = id_from_hash("evt", &out.hash);
            let real = oic_audit::derive_event_id(&b)?;
            ensure_eq(id.as_bytes(), real.as_str().as_bytes(), "derive_event_id")?;
            derived_id = Some(id);
            (out, "oic_audit::derive_event_id", "AuditEventIdPreimage")
        }
        (l::AUDIT_CHECKPOINT, "AuditCheckpointBody") => {
            (whole(&parse::<oic_audit::AuditCheckpointBody>(input)?, oic_audit::audit_checkpoint_hash)?, "oic_audit::audit_checkpoint_hash", "AuditCheckpointBody")
        }
        (l::AUDIT_OBJECT, "AuditObjectPreimage") => {
            (whole(&parse::<AuditObjectPreimage>(input)?, |p| oic_audit::object_commitment(&p.0, &p.1))?, "oic_audit::object_commitment", "AuditObjectPreimage")
        }
        (l::AUTHORITY_EVENT, "AuthorityEvent") => {
            (whole(&parse::<AuthorityEvent>(input)?, oic_audit::authority_event_commitment)?, "oic_audit::authority_event_commitment", "AuthorityEvent")
        }
        (dom, ty) => return Err(OicError::invalid_request(format!("no vector producer for domain {dom} and type {ty}"))),
    };
    let generic_hash = oic_canonical_encoding::domain_hash_bytes(domain, &out.canonical);
    ensure_eq(&generic_hash.0, &out.hash.0, "producer hash vs SHA256(domain || canonical)")?;
    Ok(Computed { canonical: out.canonical, hash: out.hash, derived_id, encoded_json: out.encoded_json, producer, encoded_type })
}

fn ensure_eq(a: &[u8], b: &[u8], what: &str) -> OicResult<()> {
    if a == b {
        Ok(())
    } else {
        Err(OicError::internal(format!("{what}: {} != {}", hex::encode(a), hex::encode(b))))
    }
}

fn dec<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> OicResult<Value> {
    to_json(&from_canonical_bytes::<T>(bytes)?)
}

/// Strictly decode `canonical` as the vector's encoded type and return the
/// JSON form of the decoded value.
///
/// Pass [`Computed::encoded_type`] (or a vector's `encoded_type`). Decoding
/// is strict: non-canonical bytes are refused. An unknown type name is
/// `InvalidRequest`. `domain_vectors_decode_back_to_the_input` shows it.
pub fn decode(encoded_type: &str, canonical: &[u8]) -> OicResult<Value> {
    match encoded_type {
        "AuthorizationEnvelopeBody" => dec::<AuthorizationEnvelopeBody>(canonical),
        "Intent" => dec::<Intent>(canonical),
        "Candidate" => dec::<Candidate>(canonical),
        "DecodedOperation" => dec::<DecodedOperation>(canonical),
        "EvidenceBundle" => dec::<EvidenceBundle>(canonical),
        "PolicyBundleUnsigned" => dec::<PolicyBundleUnsignedOwned>(canonical),
        "ApprovalGrantBody" => dec::<ApprovalGrantBody>(canonical),
        "PreviewCommitment" => dec::<PreviewCommitmentOwned>(canonical),
        "AuthorityReceiptBody" => dec::<AuthorityReceiptBody>(canonical),
        "ResourceClaims" => dec::<ResourceClaims>(canonical),
        "ChainProfile" => dec::<ChainProfile>(canonical),
        "AuditEventBody" => dec::<AuditEventBody>(canonical),
        "KeyDescriptor" => dec::<KeyDescriptor>(canonical),
        "PublicKey" => dec::<PublicKey>(canonical),
        "FreezeProposal" => dec::<FreezeProposal>(canonical),
        "UnfreezeProposal" => dec::<UnfreezeProposal>(canonical),
        "DestinationUnsigned" => dec::<DestinationUnsignedOwned>(canonical),
        "SignerTrustConfigUnsigned" => dec::<SignerTrustConfigUnsignedOwned>(canonical),
        "AdminRosterUnsigned" => dec::<AdminRosterUnsignedOwned>(canonical),
        "JournalEntryBody" => dec::<JournalEntryBody>(canonical),
        "ObservedMovement" => dec::<ObservedMovement>(canonical),
        "ReconciliationCheckpointBody" => dec::<ReconciliationCheckpointBody>(canonical),
        "WorkflowTrigger" => dec::<WorkflowTrigger>(canonical),
        "LifecycleEventBody" => dec::<LifecycleEventBody>(canonical),
        "ParticipantId" => dec::<ParticipantId>(canonical),
        "SessionAbortPreimage" => dec::<SessionAbortPreimage>(canonical),
        "ReservationIdPreimage" => dec::<ReservationIdPreimage>(canonical),
        "FamilyIdPreimage" => dec::<FamilyIdPreimage>(canonical),
        "IssuanceIdPreimage" => dec::<IssuanceIdPreimage>(canonical),
        "AuthorityState" => dec::<AuthorityState>(canonical),
        "CheckpointBody" => dec::<CheckpointBody>(canonical),
        "AuditEventIdPreimage" => dec::<AuditEventIdPreimageOwned>(canonical),
        "AuditCheckpointBody" => dec::<oic_audit::AuditCheckpointBody>(canonical),
        "AuditObjectPreimage" => dec::<AuditObjectPreimage>(canonical),
        "AuthorityEvent" => dec::<AuthorityEvent>(canonical),
        other => Err(OicError::invalid_request(format!("no decoder for encoded type {other}"))),
    }
}

/// Build a complete [`DomainVector`] from an input value, checking that the
/// hash the caller obtained directly from the typed object (`expected_hash`)
/// equals what [`compute`] derives from the JSON form.
///
/// The generator calls it for every fixture; a mismatch is an `Internal`
/// error naming the vector, which means the JSON form loses information.
/// `ed25519` is left `None` for the caller to fill.
pub fn make_vector<T: Serialize>(name: &str, domain: &str, type_name: &str, input: &T, expected_hash: Hash32) -> OicResult<DomainVector> {
    let input = to_json(input)?;
    let c = compute(domain, type_name, &input)?;
    if c.hash != expected_hash {
        return Err(OicError::internal(format!("{name}: typed producer hash {expected_hash} != JSON-derived hash {}", c.hash)));
    }
    Ok(DomainVector {
        name: name.to_string(),
        domain: domain.to_string(),
        type_name: type_name.to_string(),
        encoded_type: c.encoded_type.to_string(),
        producer: c.producer.to_string(),
        input,
        canonical_cbor_hex: hex::encode(&c.canonical),
        hash_hex: c.hash.to_hex(),
        derived_id: c.derived_id,
        ed25519: None,
    })
}

/// Pretty JSON with a trailing newline, the on-disk vector form. The
/// generator writes files with it and the conformance test compares the
/// committed files with it byte for byte.
pub fn to_file_json<T: Serialize>(v: &T) -> OicResult<String> {
    let mut s = serde_json::to_string_pretty(v).map_err(json_err)?;
    s.push('\n');
    Ok(s)
}
