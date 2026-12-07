//! Pure WebAuthn ES256 approval assertions (RFC 0003 §§15.5–15.6).
//!
//! Trust is entirely caller supplied: an already enrolled **approval-only** P-256
//! key, its RP ID and exact serialized approver origins, and the independently
//! computed 32-byte grant hash. Nothing in an assertion enrolls a key or selects
//! an RP, origin, algorithm, or challenge. SEC1 compressed and uncompressed keys
//! are accepted; COSE key/enrollment/attestation parsing is outside this crate.
//!
//! This deliberately narrow profile requires UP and UV, forbids cross-origin
//! use and any `topOrigin`, rejects unknown/duplicate JSON members, and supports
//! exactly 37-byte authenticator data: no attested data, extensions, or reserved
//! flag bits. Chromium's optional `other_keys_can_be_added_here` marker is known
//! only with its exact emitted string. JSON itself need not be canonical. One
//! leading UTF-8 BOM is stripped for parsing, but the signature hashes the
//! **original** client data bytes.
//!
//! A login also uses `webauthn.get`. If the caller enrolls the same key/RP/origins
//! for login and approval, a login with a grant-hash challenge is indistinguishable
//! from approval. Purpose separation and admin-approved enrollment are mandatory
//! caller responsibilities. This verifier does not perform grant expiry, policy,
//! proposer separation, distinct-person/quorum checks, ordering, replay tracking,
//! browser ceremony handling, or approval recording.
//!
//! Returned backup flags and counters are authenticated observations, not policy.
//! Callers must compare BE with enrollment and apply device-bound/attestation
//! policy themselves. BS may change; BS without BE is invalid. Zero counters are
//! valid. Non-increasing counters can be alerts, but **are not clone defense**.
//!
//! References: W3C WebAuthn Level 3 [§7.2][assertion], [§6.1][auth-data], and
//! [§6.5.5][der]. The canonical CBOR carrier is the repository security profile,
//! not JSON/base64 text or an unconstrained browser response object.
//!
//! [assertion]: https://www.w3.org/TR/webauthn-3/#sctn-verifying-assertion
//! [auth-data]: https://www.w3.org/TR/webauthn-3/#sctn-authenticator-data
//! [der]: https://www.w3.org/TR/webauthn-3/#sctn-signature-attestation-types
//!
//! ## How to use it
//!
//! 1. At enrollment, after an admin approves the key, check it with
//!    [`validate_credential`] and store the SEC1 key, RP ID, and origins.
//! 2. Compute the grant hash yourself from the grant being approved, and
//!    use it as the browser challenge.
//! 3. When the approver's assertion arrives, call [`verify_assertion`] with
//!    the raw fields, or [`verify_canonical_assertion`] with the canonical
//!    CBOR carrier (the `WebAuthnEs256` signature bytes, built with
//!    [`encode_assertion`]). An `Ok` [`VerifiedAssertion`] means only that this
//!    enrolled key signed this grant hash under this profile; the caller still
//!    applies expiry, quorum, replay, and backup-flag policy.
//!
//! Callers in this repository: `oic-policy-kernel` (grant approvals) and the
//! user-share path in `oic-crypto-provider-frost-ed25519`.
//!
//! ```
//! use oic_webauthn::*;
//! // Configuration is checked before any key or assertion is parsed.
//! let no_origins = EnrolledCredential { public_key_sec1: &[0; 33], rp_id: "custody.example", allowed_origins: &[] };
//! assert_eq!(validate_credential(&no_origins), Err(Error::InvalidConfiguration));
//! // A 33-byte buffer that is not a curve point is refused.
//! let bad_key = EnrolledCredential { allowed_origins: &["https://custody.example"], ..no_origins };
//! assert_eq!(validate_credential(&bad_key), Err(Error::InvalidPublicKey));
//! ```
//!
//! `tests/assertions.rs` shows real assertions verifying
//! (`genuine_assertion_roundtrips_canonical_with_both_sec1_key_encodings`,
//! `unchanged_independent_w3c_es256_assertion_with_high_s_verifies`,
//! `unchanged_chromium_assertion_with_optional_grease_verifies`) and every
//! refusal (`correctly_signed_wrong_type_challenge_origin_and_rp_are_rejected`,
//! `presence_verification_and_backup_flags_have_explicit_semantics`,
//! `cross_origin_and_any_top_origin_are_rejected_with_valid_signatures`,
//! `field_and_carrier_size_boundaries_and_truncation_fail_closed`,
//! `der_not_raw_rs_and_canonical_cbor_are_required`).

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use oic_canonical_encoding::{canonical_bytes, from_canonical_bytes};
use p256::ecdsa::{signature::Verifier as _, Signature, VerifyingKey};
use serde::{de::IgnoredAny, Deserialize, Deserializer, Serialize};
use sha2::{Digest as _, Sha256};

/// Exact authenticator data length this profile accepts: RP ID hash (32),
/// flags (1), and sign count (4). Longer input is [`Error::TooLarge`]; shorter
/// is [`Error::InvalidAuthenticatorData`].
pub const AUTHENTICATOR_DATA_LEN: usize = 37;
/// Longest `clientDataJSON` accepted; longer is [`Error::TooLarge`].
pub const MAX_CLIENT_DATA_JSON_LEN: usize = 4096;
/// Longest DER signature accepted; longer is [`Error::TooLarge`].
pub const MAX_SIGNATURE_LEN: usize = 72;
/// Longest canonical carrier [`verify_canonical_assertion`] accepts.
/// Checked before canonical CBOR decoding allocates any assertion fields.
pub const MAX_ASSERTION_LEN: usize = 8192;
/// Longest RP ID an [`EnrolledCredential`] may name; longer is
/// [`Error::InvalidConfiguration`].
pub const MAX_RP_ID_LEN: usize = 253;
/// Longest allowed origin; longer is [`Error::InvalidConfiguration`].
pub const MAX_ORIGIN_LEN: usize = 2048;
/// Most allowed origins per credential; more is
/// [`Error::InvalidConfiguration`].
pub const MAX_ALLOWED_ORIGINS: usize = 16;

/// Already trusted enrollment configuration, never copied from assertion fields.
/// Origins are exact serialized strings: no wildcards, suffix matching, URL
/// normalization, or discovery. Enrollment must validate the RP/origin relation
/// and the security of each distribution channel.
///
/// Build it from your enrollment record for every call to
/// [`validate_credential`], [`verify_assertion`], or
/// [`verify_canonical_assertion`].
#[derive(Clone, Copy, Debug)]
pub struct EnrolledCredential<'a> {
    /// P-256 public key, SEC1 compressed (33 bytes) or uncompressed (65).
    pub public_key_sec1: &'a [u8],
    /// RP ID whose SHA-256 must match the authenticator data; non-empty
    /// printable ASCII up to [`MAX_RP_ID_LEN`] bytes.
    pub rp_id: &'a str,
    /// Exact origins `clientDataJSON.origin` may equal: 1 to
    /// [`MAX_ALLOWED_ORIGINS`] printable ASCII strings, never `"null"`.
    pub allowed_origins: &'a [&'a str],
}

/// Original assertion bytes. `signature` is an ASN.1 DER Ecdsa-Sig-Value, not
/// IEEE-P1363 `r || s`. Both high- and low-S valid ES256 signatures are accepted.
///
/// Fill it with the bytes the browser returned, unmodified, and pass it to
/// [`verify_assertion`] or [`encode_assertion`]. `Debug` is redacted.
#[derive(Clone, Copy)]
pub struct Assertion<'a> {
    /// `authenticatorData`, exactly [`AUTHENTICATOR_DATA_LEN`] bytes.
    pub authenticator_data: &'a [u8],
    /// The original `clientDataJSON` bytes, at most
    /// [`MAX_CLIENT_DATA_JSON_LEN`]; never re-serialize it.
    pub client_data_json: &'a [u8],
    /// DER ECDSA signature, at most [`MAX_SIGNATURE_LEN`] bytes.
    pub signature: &'a [u8],
}

impl std::fmt::Debug for Assertion<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Assertion([REDACTED])")
    }
}

/// What a successful verification returns: authenticated observations from
/// the authenticator data, not policy decisions. Compare `backup_eligible`
/// with the enrollment record and apply your own counter and device policy.
/// See `presence_verification_and_backup_flags_have_explicit_semantics`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedAssertion {
    /// The authenticator's signature counter; zero is valid.
    pub sign_count: u32,
    /// The BE flag: the credential may be backed up or synced.
    pub backup_eligible: bool,
    /// The BS flag: the credential is currently backed up. Never true when
    /// `backup_eligible` is false.
    pub backup_state: bool,
}

/// Stable rejection categories without attacker-controlled error strings.
///
/// Match on the variant to log or count refusals; every variant means the
/// approval must not be recorded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The RP ID or origin list breaks the [`EnrolledCredential`] limits.
    InvalidConfiguration,
    /// The key is not 33 or 65 bytes or is not a P-256 point.
    InvalidPublicKey,
    /// A field or the canonical carrier is over its size limit.
    TooLarge,
    /// The canonical carrier is not exactly the expected canonical CBOR map,
    /// or could not be encoded.
    InvalidCbor,
    /// `clientDataJSON` is not one JSON object, is malformed, or has an
    /// unknown or duplicate member.
    InvalidClientData,
    /// Authenticator data is not exactly 37 bytes, or sets the AT, ED, or a
    /// reserved flag bit.
    InvalidAuthenticatorData,
    /// `clientDataJSON.type` is not `webauthn.get`.
    WrongType,
    /// The challenge is not the 43-character base64url of the expected grant
    /// hash.
    WrongChallenge,
    /// The origin is not one of the enrolled origins.
    WrongOrigin,
    /// `crossOrigin` is true or `topOrigin` is present.
    CrossOrigin,
    /// The authenticator data's RP ID hash is not SHA-256 of the enrolled RP ID.
    WrongRpId,
    /// The UP (user present) flag is clear.
    UserPresenceRequired,
    /// The UV (user verified) flag is clear.
    UserVerificationRequired,
    /// BS (backed up) is set without BE (backup eligible).
    InvalidBackupFlags,
    /// The signature is not DER or does not verify under the enrolled key.
    InvalidSignature,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "WebAuthn assertion: {self:?}")
    }
}

impl std::error::Error for Error {}

/// Validate bounded enrollment configuration and a P-256 SEC1 curve point,
/// without requiring an assertion. This is not enrollment authorization or proof
/// of key possession. Both SEC1 encodings are accepted; consumers requiring one
/// representation must additionally require 33-byte compressed SEC1 at enrollment.
/// RP/origin relationship, channel security, purpose, and BE policy remain external.
///
/// Call it when enrolling a credential so a bad key or configuration is
/// refused then rather than at the first approval. Returns
/// [`Error::InvalidConfiguration`] or [`Error::InvalidPublicKey`]. See
/// `enrollment_validation_checks_key_points_and_configuration_without_an_assertion`.
pub fn validate_credential(enrolled: &EnrolledCredential<'_>) -> Result<(), Error> {
    credential_key(enrolled).map(|_| ())
}

/// Verify one raw assertion against independent enrollment and grant state.
/// This function has no clock, storage, network, entropy, or mutable state.
///
/// Checks run in this order: size limits and the 37-byte authenticator data
/// length, enrollment configuration and key,
/// client data (type, challenge, origin, cross-origin), authenticator data
/// (RP ID hash, flags, UP, UV, backup flags), then the signature. The first
/// failure is returned as an [`Error`]. See `tests/assertions.rs`.
pub fn verify_assertion(
    enrolled: &EnrolledCredential<'_>,
    expected_grant_hash: &[u8; 32],
    assertion: Assertion<'_>,
) -> Result<VerifiedAssertion, Error> {
    check_limits(assertion)?;
    let public_key = credential_key(enrolled)?;

    let json = assertion
        .client_data_json
        .strip_prefix(&[0xef, 0xbb, 0xbf])
        .unwrap_or(assertion.client_data_json);
    // Serde's struct visitor also accepts positional arrays. WebAuthn requires
    // a JSON object; serde_json still validates all syntax and duplicate fields.
    if json.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(Error::InvalidClientData);
    }
    let client: ClientData = serde_json::from_slice(json).map_err(|_| Error::InvalidClientData)?;
    if client.ceremony_type != "webauthn.get" {
        return Err(Error::WrongType);
    }
    // A fixed grant hash has exactly 43 canonical unpadded base64url characters.
    // The library also rejects nonzero unused bits and padding/alternate alphabets.
    if client.challenge.len() != 43
        || URL_SAFE_NO_PAD
            .decode(client.challenge.as_bytes())
            .ok()
            .as_deref()
            != Some(expected_grant_hash.as_slice())
    {
        return Err(Error::WrongChallenge);
    }
    if !enrolled.allowed_origins.contains(&client.origin.as_str()) {
        return Err(Error::WrongOrigin);
    }
    if client.cross_origin || client.top_origin_present {
        return Err(Error::CrossOrigin);
    }

    let auth = assertion.authenticator_data;
    if auth[..32] != Sha256::digest(enrolled.rp_id.as_bytes())[..] {
        return Err(Error::WrongRpId);
    }
    let flags = auth[32];
    // AT, ED, and both RFU bits are outside this bounded v1 profile.
    if flags & (0x40 | 0x80 | 0x02 | 0x20) != 0 {
        return Err(Error::InvalidAuthenticatorData);
    }
    if flags & 0x01 == 0 {
        return Err(Error::UserPresenceRequired);
    }
    if flags & 0x04 == 0 {
        return Err(Error::UserVerificationRequired);
    }
    let backup_eligible = flags & 0x08 != 0;
    let backup_state = flags & 0x10 != 0;
    if backup_state && !backup_eligible {
        return Err(Error::InvalidBackupFlags);
    }

    let signature =
        Signature::from_der(assertion.signature).map_err(|_| Error::InvalidSignature)?;
    let mut signed = [0_u8; AUTHENTICATOR_DATA_LEN + 32];
    signed[..AUTHENTICATOR_DATA_LEN].copy_from_slice(auth);
    signed[AUTHENTICATOR_DATA_LEN..].copy_from_slice(&Sha256::digest(assertion.client_data_json));
    // ES256 hashes this 69-byte message once more with SHA-256. The original
    // clientDataJSON is hashed above, never reserialized/normalized JSON.
    public_key
        .verify(&signed, &signature)
        .map_err(|_| Error::InvalidSignature)?;
    Ok(VerifiedAssertion {
        sign_count: u32::from_be_bytes([auth[33], auth[34], auth[35], auth[36]]),
        backup_eligible,
        backup_state,
    })
}

/// Verify `SignatureBytes.bytes` for `WebAuthnEs256`: exactly the canonical CBOR
/// map `{authenticator_data: bstr, client_data_json: bstr, signature: bstr}`.
/// Duplicate/unknown keys, nonminimal/indefinite encodings, arrays instead of
/// byte strings, and trailing bytes are rejected by the shared canonical codec.
///
/// Use it on stored or transmitted `SignatureBytes`; carrier problems return
/// [`Error::TooLarge`] or [`Error::InvalidCbor`], and the decoded fields then
/// go through [`verify_assertion`]. See `der_not_raw_rs_and_canonical_cbor_are_required`.
pub fn verify_canonical_assertion(
    enrolled: &EnrolledCredential<'_>,
    expected_grant_hash: &[u8; 32],
    encoded: &[u8],
) -> Result<VerifiedAssertion, Error> {
    if encoded.len() > MAX_ASSERTION_LEN {
        return Err(Error::TooLarge);
    }
    let raw: OwnedAssertion = from_canonical_bytes(encoded).map_err(|_| Error::InvalidCbor)?;
    verify_assertion(
        enrolled,
        expected_grant_hash,
        Assertion {
            authenticator_data: &raw.authenticator_data,
            client_data_json: &raw.client_data_json,
            signature: &raw.signature,
        },
    )
}

/// Encode the bounded raw fields into the canonical carrier. Encoding is not
/// verification: callers must still verify before recording an approval.
///
/// Refuses fields over their limits ([`Error::TooLarge`]) or authenticator
/// data that is not 37 bytes ([`Error::InvalidAuthenticatorData`]). The output
/// is what [`verify_canonical_assertion`] reads.
pub fn encode_assertion(assertion: Assertion<'_>) -> Result<Vec<u8>, Error> {
    check_limits(assertion)?;
    canonical_bytes(&BorrowedAssertion {
        authenticator_data: assertion.authenticator_data,
        client_data_json: assertion.client_data_json,
        signature: assertion.signature,
    })
    .map_err(|_| Error::InvalidCbor)
}

fn check_limits(assertion: Assertion<'_>) -> Result<(), Error> {
    if assertion.authenticator_data.len() > AUTHENTICATOR_DATA_LEN
        || assertion.client_data_json.len() > MAX_CLIENT_DATA_JSON_LEN
        || assertion.signature.len() > MAX_SIGNATURE_LEN
    {
        return Err(Error::TooLarge);
    }
    if assertion.authenticator_data.len() != AUTHENTICATOR_DATA_LEN {
        return Err(Error::InvalidAuthenticatorData);
    }
    Ok(())
}

fn credential_key(enrolled: &EnrolledCredential<'_>) -> Result<VerifyingKey, Error> {
    let valid_text = |s: &str, max: usize| {
        !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_graphic())
    };
    if !valid_text(enrolled.rp_id, MAX_RP_ID_LEN)
        || enrolled.allowed_origins.is_empty()
        || enrolled.allowed_origins.len() > MAX_ALLOWED_ORIGINS
        || enrolled
            .allowed_origins
            .iter()
            .any(|o| !valid_text(o, MAX_ORIGIN_LEN) || *o == "null")
    {
        return Err(Error::InvalidConfiguration);
    }
    if !matches!(enrolled.public_key_sec1.len(), 33 | 65) {
        return Err(Error::InvalidPublicKey);
    }
    VerifyingKey::from_sec1_bytes(enrolled.public_key_sec1).map_err(|_| Error::InvalidPublicKey)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientData {
    #[serde(rename = "type")]
    ceremony_type: String,
    challenge: String,
    origin: String,
    #[serde(default, rename = "crossOrigin")]
    cross_origin: bool,
    #[serde(default, rename = "topOrigin", deserialize_with = "present")]
    top_origin_present: bool,
    #[serde(
        default,
        rename = "other_keys_can_be_added_here",
        deserialize_with = "chromium_grease"
    )]
    _chromium_grease: (),
}

fn chromium_grease<'de, D: Deserializer<'de>>(deserializer: D) -> Result<(), D::Error> {
    // Chromium randomly emits this compatibility marker. Keep the bounded
    // profile closed to other additions; the full original JSON remains signed.
    // https://github.com/chromium/chromium/blob/main/components/webauthn/core/browser/client_data_json.cc
    let marker = String::deserialize(deserializer)?;
    if marker == "do not compare clientDataJSON against a template. See https://goo.gl/yabPex" {
        Ok(())
    } else {
        Err(serde::de::Error::custom("unsupported client data marker"))
    }
}

fn present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    IgnoredAny::deserialize(deserializer)?;
    Ok(true)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnedAssertion {
    #[serde(with = "serde_bytes")]
    authenticator_data: Vec<u8>,
    #[serde(with = "serde_bytes")]
    client_data_json: Vec<u8>,
    #[serde(with = "serde_bytes")]
    signature: Vec<u8>,
}

#[derive(Serialize)]
struct BorrowedAssertion<'a> {
    #[serde(with = "serde_bytes")]
    authenticator_data: &'a [u8],
    #[serde(with = "serde_bytes")]
    client_data_json: &'a [u8],
    #[serde(with = "serde_bytes")]
    signature: &'a [u8],
}
