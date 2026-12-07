//! AWS Nitro Enclaves attestation documents.
//!
//! A document is a COSE_Sign1 structure (RFC 9052; optionally CBOR tag 18):
//! `[protected = bstr({1: -35}), unprotected = {}, payload = bstr(doc), signature = bstr(r ‖ s)]`,
//! signed with ECDSA P-384 over SHA-384 (ES384). The payload is a CBOR map
//! with `module_id`, `digest` (`"SHA384"`), `timestamp` (ms), `pcrs`,
//! `certificate` (the signing certificate, DER), `cabundle` (root first,
//! then intermediates, DER), and optional `public_key`, `user_data`, `nonce`.
//! AWS documents the format and validation at
//! <https://docs.aws.amazon.com/enclaves/latest/user/verify-root.html>.
//!
//! [`NitroVerifier::verify`] checks, failing closed on anything else:
//!
//! 1. The COSE structure, an ES384 protected header, and a 96-byte signature.
//! 2. Every payload field: types, `digest == "SHA384"`, PCRs of 48 bytes
//!    with indexes below 32, PCR0–PCR2 present, no unknown or repeated keys.
//! 3. `cabundle[0]` is byte-for-byte the pinned root.
//! 4. Each certificate from the root down to the signing certificate is
//!    signed by its issuer with ecdsa-with-SHA384 over a P-384 key, names
//!    chain, every issuer is a CA allowed to sign certificates (basic
//!    constraints, path length, key usage), no unknown critical extension
//!    appears, and every certificate is valid at `now`. Revocation is not
//!    checked; AWS does not publish revocation for this PKI.
//! 5. The signing certificate's key verifies the COSE signature.
//!
//! The measurement is [`nitro_measurement`] over PCR0 (enclave image),
//! PCR1 (kernel and boot ramfs) and PCR2 (application). A debug-mode enclave
//! reports all three as zero.

use crate::{AttestationPlatform, AttestationVerifier, VerifiedAttestation, MEASUREMENT_DOMAIN};
use ciborium::value::Value;
use oic_canonical_encoding::domain_hash;
use oic_domain_types::*;
use p384::ecdsa::signature::Verifier as _;
use p384::ecdsa::{Signature, VerifyingKey};
use serde::Serialize;
use std::collections::BTreeMap;
use x509_cert::der::asn1::ObjectIdentifier;
use x509_cert::der::{Decode as _, DecodePem as _, Encode as _};
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage};
use x509_cert::Certificate;

/// The AWS Nitro Enclaves Root-G1 certificate (DER), the root of every
/// commercial-partition attestation document, from
/// <https://aws-nitro-enclaves.amazonaws.com/AWS_NitroEnclaves_Root-G1.zip>.
pub const AWS_NITRO_ROOT_G1_DER: &[u8] = include_bytes!("aws-nitro-enclaves-root-g1.der");
/// SHA-256 of [`AWS_NITRO_ROOT_G1_DER`], as AWS publishes it.
pub const AWS_NITRO_ROOT_G1_SHA256: &str = "641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b";

/// COSE algorithm identifier of ECDSA P-384 with SHA-384.
pub const COSE_ES384: i64 = -35;
/// The PCR length of a SHA-384 measurement register.
pub const PCR_LEN: usize = 48;
const ECDSA_WITH_SHA384: &str = "1.2.840.10045.4.3.3";
const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const SECP384R1: &str = "1.3.132.0.34";
const BASIC_CONSTRAINTS: &str = "2.5.29.19";
const KEY_USAGE: &str = "2.5.29.15";

#[derive(Serialize)]
struct NitroMeasurement<'a> {
    platform: AttestationPlatform,
    pcr0: &'a Bytes,
    pcr1: &'a Bytes,
    pcr2: &'a Bytes,
}

/// The OIC build hash of a Nitro enclave image:
/// `domain_hash(MEASUREMENT_DOMAIN, {platform: aws_nitro_enclaves, pcr0, pcr1, pcr2})`.
///
/// Compute it from the PCR values `nitro-cli describe-eif` prints for the
/// image, and list the result in the roster node's `approved_build_hashes`.
/// `InvalidRequest` when a PCR is not 48 bytes.
pub fn nitro_measurement(pcr0: &[u8], pcr1: &[u8], pcr2: &[u8]) -> OicResult<Hash32> {
    if [pcr0, pcr1, pcr2].iter().any(|p| p.len() != PCR_LEN) {
        return Err(OicError::invalid_request("Nitro PCRs are 48 bytes (SHA-384)"));
    }
    let (pcr0, pcr1, pcr2) = (Bytes(pcr0.to_vec()), Bytes(pcr1.to_vec()), Bytes(pcr2.to_vec()));
    domain_hash(MEASUREMENT_DOMAIN, &NitroMeasurement { platform: AttestationPlatform::AwsNitroEnclaves, pcr0: &pcr0, pcr1: &pcr1, pcr2: &pcr2 })
}

/// Verifies AWS Nitro Enclaves attestation documents against one pinned root.
pub struct NitroVerifier {
    root_der: Vec<u8>,
    root: Certificate,
}

fn malformed(what: &str) -> OicError {
    OicError::invalid_request(format!("malformed Nitro attestation document: {what}"))
}

fn bad_signature(what: &str) -> OicError {
    OicError::invalid_signature(format!("Nitro attestation does not verify: {what}"))
}

impl NitroVerifier {
    /// A verifier pinned to the AWS Nitro Enclaves Root-G1 certificate, for
    /// documents from the AWS commercial partitions.
    pub fn aws_root_g1() -> Self {
        Self::with_root_der(AWS_NITRO_ROOT_G1_DER).expect("the embedded AWS Nitro root parses")
    }

    /// A verifier pinned to another root, in DER: another AWS partition's
    /// root, or a test CA. `InvalidRequest` when it does not parse.
    pub fn with_root_der(der: &[u8]) -> OicResult<Self> {
        let root = Certificate::from_der(der).map_err(|_| OicError::invalid_request("root certificate is not a DER X.509 certificate"))?;
        Ok(Self { root_der: der.to_vec(), root })
    }

    /// [`Self::with_root_der`] for a PEM file's contents (as AWS ships the root).
    pub fn with_root_pem(pem: &[u8]) -> OicResult<Self> {
        let root = Certificate::from_pem(pem).map_err(|_| OicError::invalid_request("root certificate is not a PEM X.509 certificate"))?;
        let der = root.to_der().map_err(|_| OicError::invalid_request("root certificate does not re-encode"))?;
        Ok(Self { root_der: der, root })
    }

    /// The pinned root, DER.
    pub fn root_der(&self) -> &[u8] {
        &self.root_der
    }
}

/// Decode exactly one CBOR item from `bytes`; trailing bytes are refused.
fn cbor(bytes: &[u8], what: &str) -> OicResult<Value> {
    let mut rest = bytes;
    let value: Value = ciborium::de::from_reader(&mut rest).map_err(|_| malformed(what))?;
    if !rest.is_empty() {
        return Err(malformed(&format!("{what} has trailing bytes")));
    }
    Ok(value)
}

fn as_bytes(value: Value, what: &str) -> OicResult<Vec<u8>> {
    match value {
        Value::Bytes(bytes) => Ok(bytes),
        _ => Err(malformed(&format!("{what} is not a byte string"))),
    }
}

fn optional_bytes(value: Value, what: &str) -> OicResult<Option<Vec<u8>>> {
    match value {
        Value::Null => Ok(None),
        other => as_bytes(other, what).map(Some),
    }
}

fn as_u64(value: &Value, what: &str) -> OicResult<u64> {
    match value {
        Value::Integer(i) => u64::try_from(*i).map_err(|_| malformed(&format!("{what} is out of range"))),
        _ => Err(malformed(&format!("{what} is not an unsigned integer"))),
    }
}

struct Payload {
    module_id: String,
    timestamp_ms: u64,
    pcrs: BTreeMap<u8, Vec<u8>>,
    certificate: Vec<u8>,
    cabundle: Vec<Vec<u8>>,
    public_key: Option<Vec<u8>>,
    user_data: Option<Vec<u8>>,
    nonce: Option<Vec<u8>>,
}

fn parse_payload(bytes: &[u8]) -> OicResult<Payload> {
    let Value::Map(entries) = cbor(bytes, "payload")? else {
        return Err(malformed("payload is not a map"));
    };
    let mut fields: BTreeMap<String, Value> = BTreeMap::new();
    for (key, value) in entries {
        let Value::Text(key) = key else { return Err(malformed("payload key is not text")) };
        if fields.insert(key.clone(), value).is_some() {
            return Err(malformed(&format!("payload repeats {key}")));
        }
    }
    let mut take = |name: &str| fields.remove(name);
    let required = |value: Option<Value>, name: &str| value.ok_or_else(|| malformed(&format!("payload lacks {name}")));
    let module_id = match required(take("module_id"), "module_id")? {
        Value::Text(text) if !text.is_empty() => text,
        _ => return Err(malformed("module_id is not non-empty text")),
    };
    match required(take("digest"), "digest")? {
        Value::Text(text) if text == "SHA384" => {}
        _ => return Err(malformed("digest is not SHA384")),
    }
    let timestamp_ms = as_u64(&required(take("timestamp"), "timestamp")?, "timestamp")?;
    if timestamp_ms == 0 {
        return Err(malformed("timestamp is zero"));
    }
    let Value::Map(pcr_entries) = required(take("pcrs"), "pcrs")? else {
        return Err(malformed("pcrs is not a map"));
    };
    let mut pcrs = BTreeMap::new();
    for (index, value) in pcr_entries {
        let index = u8::try_from(as_u64(&index, "PCR index")?).ok().filter(|i| *i < 32).ok_or_else(|| malformed("PCR index is not below 32"))?;
        let value = as_bytes(value, "PCR")?;
        if value.len() != PCR_LEN {
            return Err(malformed("a PCR is not 48 bytes"));
        }
        if pcrs.insert(index, value).is_some() {
            return Err(malformed("pcrs repeats an index"));
        }
    }
    if !(0..3).all(|i| pcrs.contains_key(&i)) {
        return Err(malformed("pcrs lacks PCR0, PCR1 or PCR2"));
    }
    let certificate = as_bytes(required(take("certificate"), "certificate")?, "certificate")?;
    let Value::Array(bundle) = required(take("cabundle"), "cabundle")? else {
        return Err(malformed("cabundle is not an array"));
    };
    let cabundle = bundle.into_iter().map(|c| as_bytes(c, "cabundle entry")).collect::<OicResult<Vec<_>>>()?;
    if cabundle.is_empty() {
        return Err(malformed("cabundle is empty"));
    }
    let public_key = take("public_key").map(|v| optional_bytes(v, "public_key")).transpose()?.flatten();
    let user_data = take("user_data").map(|v| optional_bytes(v, "user_data")).transpose()?.flatten();
    let nonce = take("nonce").map(|v| optional_bytes(v, "nonce")).transpose()?.flatten();
    if let Some(unknown) = fields.keys().next() {
        return Err(malformed(&format!("payload has unknown field {unknown}")));
    }
    Ok(Payload { module_id, timestamp_ms, pcrs, certificate, cabundle, public_key, user_data, nonce })
}

fn p384_key(cert: &Certificate) -> OicResult<VerifyingKey> {
    let spki = &cert.tbs_certificate.subject_public_key_info;
    let curve = spki.algorithm.parameters.as_ref().and_then(|p| p.decode_as::<ObjectIdentifier>().ok()).map(|o| o.to_string());
    if spki.algorithm.oid.to_string() != EC_PUBLIC_KEY || curve.as_deref() != Some(SECP384R1) {
        return Err(bad_signature("a certificate key is not ECDSA P-384"));
    }
    VerifyingKey::from_sec1_bytes(spki.subject_public_key.raw_bytes()).map_err(|_| bad_signature("a certificate key is not a valid P-384 point"))
}

/// Check that `issuer` signed `cert` and may issue certificates with
/// `below` more CA certificates under it.
fn check_issued(issuer: &Certificate, cert: &Certificate, below: usize) -> OicResult<()> {
    let tbs = &cert.tbs_certificate;
    let issuer_name = issuer.tbs_certificate.subject.to_der().map_err(|_| malformed("certificate name"))?;
    if tbs.issuer.to_der().map_err(|_| malformed("certificate name"))? != issuer_name {
        return Err(bad_signature("certificate names do not chain"));
    }
    if cert.signature_algorithm.oid.to_string() != ECDSA_WITH_SHA384 || tbs.signature != cert.signature_algorithm {
        return Err(bad_signature("a certificate is not signed with ecdsa-with-SHA384"));
    }
    let (mut ca, mut path_len, mut cert_sign) = (false, None, true);
    for ext in issuer.tbs_certificate.extensions.iter().flatten() {
        match ext.extn_id.to_string().as_str() {
            BASIC_CONSTRAINTS => {
                let bc = BasicConstraints::from_der(ext.extn_value.as_bytes()).map_err(|_| malformed("basic constraints"))?;
                ca = bc.ca;
                path_len = bc.path_len_constraint;
            }
            KEY_USAGE => cert_sign = KeyUsage::from_der(ext.extn_value.as_bytes()).map_err(|_| malformed("key usage"))?.key_cert_sign(),
            _ => {}
        }
    }
    if !ca || !cert_sign {
        return Err(bad_signature("an issuing certificate is not a CA allowed to sign certificates"));
    }
    if path_len.is_some_and(|p| below > usize::from(p)) {
        return Err(bad_signature("a path length constraint is exceeded"));
    }
    let tbs_der = tbs.to_der().map_err(|_| malformed("certificate body"))?;
    let signature = Signature::from_der(cert.signature.raw_bytes()).map_err(|_| bad_signature("a certificate signature is not DER ECDSA"))?;
    p384_key(issuer)?.verify(&tbs_der, &signature).map_err(|_| bad_signature("a certificate signature does not verify"))
}

fn check_certificate(cert: &Certificate, now: UnixSeconds) -> OicResult<()> {
    let validity = &cert.tbs_certificate.validity;
    let (from, until) = (validity.not_before.to_unix_duration().as_secs(), validity.not_after.to_unix_duration().as_secs());
    if now.0 < from || now.0 > until {
        return Err(OicError::new(ErrorCode::StaleEvidence, "Nitro attestation certificate is outside its validity period"));
    }
    for ext in cert.tbs_certificate.extensions.iter().flatten() {
        if ext.critical && ![BASIC_CONSTRAINTS, KEY_USAGE].contains(&ext.extn_id.to_string().as_str()) {
            return Err(bad_signature("a certificate has an unknown critical extension"));
        }
    }
    Ok(())
}

impl AttestationVerifier for NitroVerifier {
    fn platform(&self) -> AttestationPlatform {
        AttestationPlatform::AwsNitroEnclaves
    }

    fn verify(&self, document: &[u8], now: UnixSeconds) -> OicResult<VerifiedAttestation> {
        let structure = match cbor(document, "COSE_Sign1")? {
            Value::Tag(18, inner) => *inner,
            Value::Tag(..) => return Err(malformed("unexpected CBOR tag")),
            other => other,
        };
        let Value::Array(items) = structure else { return Err(malformed("COSE_Sign1 is not an array")) };
        let [protected, unprotected, payload, signature]: [Value; 4] = items.try_into().map_err(|_| malformed("COSE_Sign1 does not have four items"))?;
        let protected = as_bytes(protected, "protected header")?;
        let Value::Map(header) = cbor(&protected, "protected header")? else {
            return Err(malformed("protected header is not a map"));
        };
        let alg = header.iter().find(|(k, _)| matches!(k, Value::Integer(i) if i128::from(*i) == 1)).map(|(_, v)| v);
        if header.len() != 1 || !matches!(alg, Some(Value::Integer(i)) if i128::from(*i) == i128::from(COSE_ES384)) {
            return Err(malformed("protected header is not exactly {1: -35} (ES384)"));
        }
        if !matches!(unprotected, Value::Map(_)) {
            return Err(malformed("unprotected header is not a map"));
        }
        let payload = as_bytes(payload, "payload")?;
        let signature = as_bytes(signature, "signature")?;
        let signature = Signature::from_slice(&signature).map_err(|_| bad_signature("COSE signature is not 96 bytes of r ‖ s"))?;
        let fields = parse_payload(&payload)?;

        // Chain: pinned root == cabundle[0] → cabundle[1..] → certificate.
        if fields.cabundle[0] != self.root_der {
            return Err(bad_signature("cabundle does not start with the pinned root"));
        }
        let mut chain = vec![self.root.clone()];
        for der in fields.cabundle[1..].iter().chain(std::iter::once(&fields.certificate)) {
            chain.push(Certificate::from_der(der).map_err(|_| malformed("a certificate is not DER X.509"))?);
        }
        for (i, cert) in chain.iter().enumerate() {
            check_certificate(cert, now)?;
            if i > 0 {
                check_issued(&chain[i - 1], cert, chain.len() - 1 - i)?;
            }
        }
        check_issued(&self.root, &self.root, 0).map_err(|_| bad_signature("the pinned root is not a self-signed CA"))?;

        let sig_structure = Value::Array(vec![Value::Text("Signature1".into()), Value::Bytes(protected), Value::Bytes(Vec::new()), Value::Bytes(payload)]);
        let mut to_be_signed = Vec::new();
        ciborium::ser::into_writer(&sig_structure, &mut to_be_signed).map_err(|_| OicError::internal("encoding Sig_structure failed"))?;
        let leaf = chain.last().ok_or_else(|| OicError::internal("empty chain"))?;
        p384_key(leaf)?.verify(&to_be_signed, &signature).map_err(|_| bad_signature("the document signature does not verify"))?;

        let (pcr0, pcr1, pcr2) = (&fields.pcrs[&0], &fields.pcrs[&1], &fields.pcrs[&2]);
        let debug = [pcr0, pcr1, pcr2].iter().all(|p| p.iter().all(|b| *b == 0));
        Ok(VerifiedAttestation {
            platform: AttestationPlatform::AwsNitroEnclaves,
            measurement: nitro_measurement(pcr0, pcr1, pcr2)?,
            debug,
            timestamp_ms: fields.timestamp_ms,
            module_id: fields.module_id,
            registers: fields.pcrs,
            public_key: fields.public_key,
            user_data: fields.user_data,
            nonce: fields.nonce,
        })
    }
}
