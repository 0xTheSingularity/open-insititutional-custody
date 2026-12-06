//! The AWS Nitro Enclaves verifier and the roster check.
//!
//! Three kinds of input:
//!
//! - `fixtures/aws-sample-attestation.cbor`: a real document a Nitro Secure
//!   Module issued on 2023-03-28 to a debug-mode enclave, published by AWS in
//!   aws-samples/aws-iot-validate-enclave-attestation (MIT-0). It chains to
//!   the real AWS root; its certificates expired long ago, so it verifies
//!   only as of its own timestamp.
//! - `fixtures/test-ca-*`: recorded documents signed by a test CA
//!   (`oic_tee_attestation::fixtures`). Regenerate them with
//!   `OIC_REGENERATE_NITRO_FIXTURES=1 cargo test -p oic-tee-attestation --test nitro`;
//!   the test fails when the files differ from what the generator produces.
//! - documents built in each test to fail one check at a time.
//!
//! No document here comes from hardware running this code.

use ciborium::value::Value;
use oic_domain_types::*;
use oic_membership::{Activation, AttestationPlatform, Node, PeerClass, Role, RosterBody, SignedRoster};
use oic_tee_attestation::fixtures::{certificate, cbor, encode_document, sign_cose, test_key, FixtureDocument, TestNitroPki};
use oic_tee_attestation::nitro::{nitro_measurement, NitroVerifier, AWS_NITRO_ROOT_G1_DER, AWS_NITRO_ROOT_G1_SHA256};
use oic_tee_attestation::{require_attested_build, AttestationBinding, AttestationVerifier, MEASUREMENT_DOMAIN};
use sha2::Digest as _;
use std::collections::BTreeMap;
use std::path::PathBuf;
use x509_cert::builder::Profile;
use x509_cert::name::Name;

const AWS_SAMPLE: &[u8] = include_bytes!("fixtures/aws-sample-attestation.cbor");
/// The sample's `timestamp` field (ms): 2023-03-28T11:56:00.937Z.
const AWS_SAMPLE_TIMESTAMP_MS: u64 = 1_680_004_560_937;
const NOT_BEFORE: UnixSeconds = UnixSeconds(1_700_000_000); // 2023-11-14
const NOT_AFTER: UnixSeconds = UnixSeconds(2_000_000_000); // 2033-05-18
const NOW: UnixSeconds = UnixSeconds(1_800_000_000); // 2027-01-15
const PCR0: [u8; 48] = [0x10; 48];
const PCR1: [u8; 48] = [0x11; 48];
const PCR2: [u8; 48] = [0x12; 48];

fn pki() -> TestNitroPki {
    TestNitroPki::new(1, NOT_BEFORE, NOT_AFTER)
}

fn verifier(pki: &TestNitroPki) -> NitroVerifier {
    NitroVerifier::with_root_der(&pki.root_der).unwrap()
}

fn fields() -> FixtureDocument {
    FixtureDocument::new(NOW.0 * 1000, PCR0, PCR1, PCR2)
}

fn code<T: std::fmt::Debug>(result: OicResult<T>) -> ErrorCode {
    result.unwrap_err().code
}

fn public(seed: u8) -> PublicKey {
    PublicKey { scheme: SchemeId::Ed25519Pure, bytes: ed25519_dalek::SigningKey::from_bytes(&[seed; 32]).verifying_key().to_bytes().to_vec().into() }
}

/// A roster with one signer that must present Nitro attestation of
/// `approved`. `require_attested_build` reads the roster; it does not
/// validate signatures, which the caller does first.
fn roster_requiring(approved: Vec<Hash32>) -> SignedRoster {
    let node = Node {
        node_id: NodeId::unchecked("node-0"),
        domain_id: TrustDomainId::unchecked("domain-0"),
        roles: vec![Role::Signer],
        transport_key: public(1),
        consensus_key: None,
        attestation_key: Some(public(2)),
        address: "127.0.0.1:9000".parse().unwrap(),
        peer_class: PeerClass::Primary,
        participant_keys: BTreeMap::from([(ParticipantId::unchecked("participant-0"), public(3))]),
        approved_build_hashes: approved,
        signer_instance_generation: Epoch(4),
        required_attestation: Some(AttestationPlatform::AwsNitroEnclaves),
    };
    let unattested = Node { node_id: NodeId::unchecked("node-1"), required_attestation: None, transport_key: public(5), ..node.clone() };
    SignedRoster {
        body: RosterBody {
            institution_id: InstitutionId::unchecked("institution-a"),
            environment_id: EnvironmentId::unchecked("testnet"),
            roster_epoch: 0,
            previous_roster_hash: Hash32::ZERO,
            genesis_hash: Hash32::ZERO,
            commonware_release: oic_membership::COMMONWARE_RELEASE.into(),
            wire_version: oic_membership::WIRE_VERSION,
            trust_domains: vec![],
            nodes: vec![node, unattested],
            committees: vec![],
            channel_acl: vec![],
            tolerated_domain_compromises: 1,
            activation: Activation { not_before: UnixSeconds(0), authority_commit_reference: None },
        },
        signatures: vec![],
    }
}

fn node0() -> NodeId {
    NodeId::unchecked("node-0")
}

fn binding(roster: &SignedRoster) -> Vec<u8> {
    AttestationBinding::for_node(roster, &node0()).unwrap().hash().unwrap().as_ref().to_vec()
}

#[test]
fn the_embedded_root_is_the_aws_nitro_enclaves_root_g1() {
    let digest = hex::encode(sha2::Sha256::digest(AWS_NITRO_ROOT_G1_DER));
    assert_eq!(digest, AWS_NITRO_ROOT_G1_SHA256);
    // The fingerprint AWS prints in its documentation, written out independently.
    assert_eq!(digest, "641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b");
    assert_eq!(NitroVerifier::aws_root_g1().root_der(), AWS_NITRO_ROOT_G1_DER);
}

#[test]
fn a_real_aws_document_verifies_as_of_its_timestamp_and_reports_debug_mode() {
    let at = UnixSeconds(AWS_SAMPLE_TIMESTAMP_MS / 1000);
    let aws = NitroVerifier::aws_root_g1();
    let verified = aws.verify(AWS_SAMPLE, at).unwrap();
    assert_eq!(verified.module_id, "i-0f6f8b2fe86b3853c-enc018728132a5a6b2c");
    assert_eq!(verified.timestamp_ms, AWS_SAMPLE_TIMESTAMP_MS);
    assert!(verified.debug, "the sample enclave ran in debug mode: PCR0-2 are zero");
    assert_eq!(verified.measurement, nitro_measurement(&[0; 48], &[0; 48], &[0; 48]).unwrap());
    assert_eq!((verified.user_data, verified.nonce, verified.public_key), (None, None, None));
    // The same document under the COSE_Sign1 tag (18).
    let tagged = [&[0xd2][..], AWS_SAMPLE].concat();
    assert_eq!(aws.verify(&tagged, at).unwrap().measurement, verified.measurement);
    // Its short-lived signing certificate expired within a day.
    assert_eq!(code(aws.verify(AWS_SAMPLE, UnixSeconds(at.0 + 86_400))), ErrorCode::StaleEvidence);
    // Under another root, or with any signed byte changed, it does not verify.
    assert_eq!(code(verifier(&pki()).verify(AWS_SAMPLE, at)), ErrorCode::InvalidSignature);
    let timestamp_byte = AWS_SAMPLE.windows(9).position(|w| w == b"timestamp").unwrap() + 10;
    let mut changed = AWS_SAMPLE.to_vec();
    changed[timestamp_byte] ^= 1;
    assert_eq!(code(aws.verify(&changed, at)), ErrorCode::InvalidSignature);
    let mut changed_signature = AWS_SAMPLE.to_vec();
    *changed_signature.last_mut().unwrap() ^= 1;
    assert_eq!(code(aws.verify(&changed_signature, at)), ErrorCode::InvalidSignature);
    // A38: even when an admin listed the debug measurement, a debug image is refused.
    let roster = roster_requiring(vec![verified.measurement]);
    let error = require_attested_build(&roster, &node0(), AWS_SAMPLE, &aws, at, 3600, None).unwrap_err();
    assert_eq!(error.code, ErrorCode::PeerNotAdmitted);
    assert!(error.detail.contains("debug"), "{}", error.detail);
}

#[test]
fn the_measurement_is_a_domain_hash_of_pcr0_to_pcr2() {
    // Recompute independently: SHA-256(tag || canonical CBOR), per oic-canonical-encoding's domain_hash.
    #[derive(serde::Serialize)]
    struct M<'a> {
        platform: AttestationPlatform,
        pcr0: &'a Bytes,
        pcr1: &'a Bytes,
        pcr2: &'a Bytes,
    }
    let (a, b, c) = (Bytes(PCR0.to_vec()), Bytes(PCR1.to_vec()), Bytes(PCR2.to_vec()));
    let expected = oic_canonical_encoding::domain_hash(MEASUREMENT_DOMAIN, &M { platform: AttestationPlatform::AwsNitroEnclaves, pcr0: &a, pcr1: &b, pcr2: &c }).unwrap();
    assert_eq!(nitro_measurement(&PCR0, &PCR1, &PCR2).unwrap(), expected);
    // Each register counts, and order matters.
    assert_ne!(nitro_measurement(&PCR1, &PCR0, &PCR2).unwrap(), expected);
    assert_ne!(nitro_measurement(&PCR0, &PCR1, &[0x13; 48]).unwrap(), expected);
    assert_eq!(code(nitro_measurement(&PCR0[..32], &PCR1, &PCR2)), ErrorCode::InvalidRequest);
}

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

/// The recorded test-CA documents: one production-mode document bound to
/// `node-0` of [`roster`], and one debug-mode document.
fn recorded() -> Vec<(&'static str, Vec<u8>)> {
    let pki = pki();
    let roster = roster_requiring(vec![]);
    vec![
        ("test-ca-root.der", pki.root_der.clone()),
        ("test-ca-attestation.cbor", pki.document(&fields().with_user_data(&binding(&roster)).with_nonce(b"oic-test-nonce"))),
        ("test-ca-attestation-debug.cbor", pki.document(&FixtureDocument::new(NOW.0 * 1000, [0; 48], [0; 48], [0; 48]).with_user_data(&binding(&roster)))),
    ]
}

#[test]
fn recorded_test_ca_documents_match_their_generator() {
    let regenerate = std::env::var_os("OIC_REGENERATE_NITRO_FIXTURES").is_some();
    for (name, bytes) in recorded() {
        let path = fixture_dir().join(name);
        if regenerate {
            std::fs::write(&path, &bytes).unwrap();
        }
        assert_eq!(std::fs::read(&path).unwrap(), bytes, "{name}: rerun with OIC_REGENERATE_NITRO_FIXTURES=1");
    }
}

#[test]
fn recorded_documents_pass_the_roster_check_only_with_their_approved_build() {
    let root = std::fs::read(fixture_dir().join("test-ca-root.der")).unwrap();
    let document = std::fs::read(fixture_dir().join("test-ca-attestation.cbor")).unwrap();
    let debug = std::fs::read(fixture_dir().join("test-ca-attestation-debug.cbor")).unwrap();
    let verifier = NitroVerifier::with_root_der(&root).unwrap();
    let approved = nitro_measurement(&PCR0, &PCR1, &PCR2).unwrap();
    let roster = roster_requiring(vec![Hash32([9; 32]), approved]);

    let verified = verifier.verify(&document, NOW).unwrap();
    assert!(!verified.debug);
    assert_eq!(verified.measurement, approved);
    assert_eq!(verified.registers.keys().copied().collect::<Vec<_>>(), vec![0, 1, 2, 3, 4, 8]);
    let passed = require_attested_build(&roster, &node0(), &document, &verifier, NOW, 60, Some(b"oic-test-nonce")).unwrap();
    assert_eq!((passed.build_hash, passed.platform, passed.timestamp_ms), (approved, AttestationPlatform::AwsNitroEnclaves, NOW.0 * 1000));
    // Without a nonce requirement it also passes; with another nonce it does not.
    require_attested_build(&roster, &node0(), &document, &verifier, NOW, 60, None).unwrap();
    assert_eq!(code(require_attested_build(&roster, &node0(), &document, &verifier, NOW, 60, Some(b"other"))), ErrorCode::PeerNotAdmitted);
    // An unapproved build: the roster lists only other hashes.
    let other = roster_requiring(vec![Hash32([9; 32])]);
    let error = require_attested_build(&other, &node0(), &document, &verifier, NOW, 60, None).unwrap_err();
    assert!(error.code == ErrorCode::PeerNotAdmitted && error.detail.contains("not an approved build"), "{error}");
    // A debug enclave, even with its zero measurement approved.
    let zero = roster_requiring(vec![nitro_measurement(&[0; 48], &[0; 48], &[0; 48]).unwrap()]);
    let error = require_attested_build(&zero, &node0(), &debug, &verifier, NOW, 60, None).unwrap_err();
    assert!(error.detail.contains("debug"), "{error}");
}

#[test]
fn the_binding_ties_a_document_to_one_node_transport_key_and_generation() {
    let pki = pki();
    let verifier = verifier(&pki);
    let approved = nitro_measurement(&PCR0, &PCR1, &PCR2).unwrap();
    let roster = roster_requiring(vec![approved]);
    let document = pki.document(&fields().with_user_data(&binding(&roster)));
    require_attested_build(&roster, &node0(), &document, &verifier, NOW, 60, None).unwrap();

    // The same roster after the node was replaced by a newer generation, or
    // moved to another transport key: the old document no longer binds.
    let mut newer = roster.clone();
    newer.body.nodes[0].signer_instance_generation = Epoch(5);
    assert_eq!(code(require_attested_build(&newer, &node0(), &document, &verifier, NOW, 60, None)), ErrorCode::PeerNotAdmitted);
    let mut moved = roster.clone();
    moved.body.nodes[0].transport_key = public(9);
    assert_eq!(code(require_attested_build(&moved, &node0(), &document, &verifier, NOW, 60, None)), ErrorCode::PeerNotAdmitted);
    // Another institution's roster with the same node name.
    let mut foreign = roster.clone();
    foreign.body.institution_id = InstitutionId::unchecked("institution-b");
    assert_eq!(code(require_attested_build(&foreign, &node0(), &document, &verifier, NOW, 60, None)), ErrorCode::PeerNotAdmitted);
    // No user_data, or user_data that is not exactly the binding.
    let none = pki.document(&fields());
    assert_eq!(code(require_attested_build(&roster, &node0(), &none, &verifier, NOW, 60, None)), ErrorCode::PeerNotAdmitted);
    let mut longer = binding(&roster);
    longer.push(0);
    let padded = pki.document(&fields().with_user_data(&longer));
    assert_eq!(code(require_attested_build(&roster, &node0(), &padded, &verifier, NOW, 60, None)), ErrorCode::PeerNotAdmitted);

    // The binding is SHA-256 over the domain tag and the canonical fields.
    #[derive(serde::Serialize)]
    struct B {
        institution_id: InstitutionId,
        environment_id: EnvironmentId,
        node_id: NodeId,
        signer_instance_generation: Epoch,
        transport_key: PublicKey,
    }
    let expected = oic_canonical_encoding::domain_hash(
        "OIC/TEE_BINDING/v1",
        &B {
            institution_id: InstitutionId::unchecked("institution-a"),
            environment_id: EnvironmentId::unchecked("testnet"),
            node_id: node0(),
            signer_instance_generation: Epoch(4),
            transport_key: public(1),
        },
    )
    .unwrap();
    assert_eq!(binding(&roster), expected.as_ref().to_vec());
}

#[test]
fn the_roster_check_requires_the_roster_requirement_and_a_fresh_document() {
    let pki = pki();
    let verifier = verifier(&pki);
    let roster = roster_requiring(vec![nitro_measurement(&PCR0, &PCR1, &PCR2).unwrap()]);
    let at = |ms: u64| pki.document(&FixtureDocument { timestamp_ms: ms, ..fields().with_user_data(&binding(&roster)) });
    // Age: exactly max_age old passes, one second more does not; a little clock skew is allowed.
    require_attested_build(&roster, &node0(), &at((NOW.0 - 60) * 1000), &verifier, NOW, 60, None).unwrap();
    assert_eq!(code(require_attested_build(&roster, &node0(), &at((NOW.0 - 61) * 1000), &verifier, NOW, 60, None)), ErrorCode::PeerNotAdmitted);
    require_attested_build(&roster, &node0(), &at((NOW.0 + 30) * 1000), &verifier, NOW, 60, None).unwrap();
    assert_eq!(code(require_attested_build(&roster, &node0(), &at((NOW.0 + 31) * 1000), &verifier, NOW, 60, None)), ErrorCode::PeerNotAdmitted);
    // A node the roster does not require attestation of, or does not list.
    let document = at(NOW.0 * 1000);
    assert_eq!(code(require_attested_build(&roster, &NodeId::unchecked("node-1"), &document, &verifier, NOW, 60, None)), ErrorCode::UnsupportedCapability);
    assert_eq!(code(require_attested_build(&roster, &NodeId::unchecked("node-9"), &document, &verifier, NOW, 60, None)), ErrorCode::PeerNotAdmitted);
    // A verifier's own error propagates unchanged.
    struct FailingVerifier;
    impl AttestationVerifier for FailingVerifier {
        fn platform(&self) -> AttestationPlatform {
            AttestationPlatform::AwsNitroEnclaves
        }
        fn verify(&self, _: &[u8], _: UnixSeconds) -> OicResult<oic_tee_attestation::VerifiedAttestation> {
            Err(OicError::internal("verifier failed"))
        }
    }
    assert_eq!(code(require_attested_build(&roster, &node0(), &document, &FailingVerifier, NOW, 60, None)), ErrorCode::Internal);
}

#[test]
fn chains_that_do_not_lead_to_the_pinned_root_are_refused() {
    let pki = pki();
    let verifier = verifier(&pki);
    let doc = fields();
    verifier.verify(&pki.document(&doc), NOW).unwrap();
    let bundle = vec![pki.root_der.clone(), pki.intermediate_der.clone()];

    // Another CA entirely.
    let other = TestNitroPki::new(2, NOT_BEFORE, NOT_AFTER);
    assert_eq!(code(verifier.verify(&other.document(&doc), NOW)), ErrorCode::InvalidSignature);
    // Another CA's chain behind our root in cabundle[0].
    let spliced = encode_document(&doc, &other.leaf_der, &[pki.root_der.clone(), other.intermediate_der.clone()], &other.leaf_key);
    assert_eq!(code(verifier.verify(&spliced, NOW)), ErrorCode::InvalidSignature);
    // Our chain, but the document signed by a key that is not the signing certificate's.
    assert_eq!(code(verifier.verify(&encode_document(&doc, &pki.leaf_der, &bundle, &pki.intermediate_key), NOW)), ErrorCode::InvalidSignature);
    // The intermediate left out of the bundle.
    assert_eq!(code(verifier.verify(&encode_document(&doc, &pki.leaf_der, &[pki.root_der.clone()], &pki.leaf_key), NOW)), ErrorCode::InvalidSignature);
    // Intermediates in the wrong order, or the root repeated.
    let reordered = encode_document(&doc, &pki.leaf_der, &[pki.intermediate_der.clone(), pki.root_der.clone()], &pki.leaf_key);
    assert_eq!(code(verifier.verify(&reordered, NOW)), ErrorCode::InvalidSignature);

    // An issuer that is not a CA: a leaf certificate under the root
    // "issuing" the signing certificate.
    let names = |n: &str| format!("CN={n},O=OIC test only,C=US");
    let fake_issuer_key = test_key(1, 9);
    let fake_issuer = certificate(
        Profile::Leaf { issuer: names("oic-test-nitro-root-1").parse::<Name>().unwrap(), enable_key_agreement: false, enable_key_encipherment: false },
        9,
        TestNitroPki::validity(NOT_BEFORE, NOT_AFTER),
        &names("not-a-ca"),
        &fake_issuer_key,
        &pki.root_key,
    );
    let leaf_key = test_key(1, 10);
    let under_leaf = certificate(
        Profile::Leaf { issuer: names("not-a-ca").parse::<Name>().unwrap(), enable_key_agreement: false, enable_key_encipherment: false },
        10,
        TestNitroPki::validity(NOT_BEFORE, NOT_AFTER),
        &names("enclave"),
        &leaf_key,
        &fake_issuer_key,
    );
    let document = encode_document(&doc, &under_leaf, &[pki.root_der.clone(), fake_issuer], &leaf_key);
    let error = verifier.verify(&document, NOW).unwrap_err();
    assert!(error.code == ErrorCode::InvalidSignature && error.detail.contains("not a CA"), "{error}");

    // A forged intermediate: it names our root as issuer and carries the same
    // subject as the real intermediate, but another key signed it.
    let attacker = test_key(1, 20);
    let forged_intermediate = certificate(
        Profile::SubCA { issuer: names("oic-test-nitro-root-1").parse::<Name>().unwrap(), path_len_constraint: Some(0) },
        2,
        TestNitroPki::validity(NOT_BEFORE, NOT_AFTER),
        &names("oic-test-nitro-zonal-1"),
        &attacker,
        &attacker,
    );
    let forged_leaf = certificate(
        Profile::Leaf { issuer: names("oic-test-nitro-zonal-1").parse::<Name>().unwrap(), enable_key_agreement: false, enable_key_encipherment: false },
        3,
        TestNitroPki::validity(NOT_BEFORE, NOT_AFTER),
        &names("enclave"),
        &leaf_key,
        &attacker,
    );
    let document = encode_document(&doc, &forged_leaf, &[pki.root_der.clone(), forged_intermediate], &leaf_key);
    let error = verifier.verify(&document, NOW).unwrap_err();
    assert!(error.detail.contains("certificate signature does not verify"), "{error}");

    // A second CA under an intermediate whose path length is zero.
    let sub_key = test_key(1, 11);
    let sub = certificate(
        Profile::SubCA { issuer: names("oic-test-nitro-zonal-1").parse::<Name>().unwrap(), path_len_constraint: None },
        11,
        TestNitroPki::validity(NOT_BEFORE, NOT_AFTER),
        &names("sub-ca"),
        &sub_key,
        &pki.intermediate_key,
    );
    let leaf = certificate(
        Profile::Leaf { issuer: names("sub-ca").parse::<Name>().unwrap(), enable_key_agreement: false, enable_key_encipherment: false },
        12,
        TestNitroPki::validity(NOT_BEFORE, NOT_AFTER),
        &names("enclave"),
        &leaf_key,
        &sub_key,
    );
    let document = encode_document(&doc, &leaf, &[pki.root_der.clone(), pki.intermediate_der.clone(), sub], &leaf_key);
    let error = verifier.verify(&document, NOW).unwrap_err();
    assert!(error.detail.contains("path length"), "{error}");
}

#[test]
fn every_certificate_must_be_valid_now() {
    let window = |from: u64, until: u64| TestNitroPki::validity(UnixSeconds(from), UnixSeconds(until));
    let wide = window(NOT_BEFORE.0, NOT_AFTER.0);
    let doc = fields();
    for (which, validities) in [
        ("signing certificate expired", [wide.clone(), wide.clone(), window(NOT_BEFORE.0, NOW.0 - 1)]),
        ("signing certificate not yet valid", [wide.clone(), wide.clone(), window(NOW.0 + 1, NOT_AFTER.0)]),
        ("intermediate expired", [wide.clone(), window(NOT_BEFORE.0, NOW.0 - 1), wide.clone()]),
        ("root expired", [window(NOT_BEFORE.0, NOW.0 - 1), wide.clone(), wide.clone()]),
    ] {
        let pki = TestNitroPki::with_validities(3, validities);
        assert_eq!(code(verifier(&pki).verify(&pki.document(&doc), NOW)), ErrorCode::StaleEvidence, "{which}");
        // Valid at the edges it names.
        let edge = if which.contains("not yet") { UnixSeconds(NOW.0 + 1) } else { UnixSeconds(NOW.0 - 1) };
        verifier(&pki).verify(&pki.document(&doc), edge).unwrap();
    }
}

/// Re-sign a hand-built payload with the test chain, so only the payload
/// check can refuse it.
fn signed_payload(pki: &TestNitroPki, entries: Vec<(Value, Value)>) -> Vec<u8> {
    sign_cose(&cbor(&Value::Map(entries)), &pki.leaf_key)
}

fn payload_entries(pki: &TestNitroPki) -> Vec<(Value, Value)> {
    let document = pki.document(&fields());
    let Value::Array(items) = ciborium::de::from_reader::<Value, _>(&document[..]).unwrap() else { panic!() };
    let Value::Bytes(payload) = &items[2] else { panic!() };
    let Value::Map(entries) = ciborium::de::from_reader::<Value, _>(&payload[..]).unwrap() else { panic!() };
    entries
}

fn text(s: &str) -> Value {
    Value::Text(s.into())
}

#[test]
fn malformed_documents_fail_closed() {
    let pki = pki();
    let verifier = verifier(&pki);
    let good = payload_entries(&pki);
    assert!(verifier.verify(&signed_payload(&pki, good.clone()), NOW).is_ok());
    let replaced = |key: &str, value: Value| -> Vec<(Value, Value)> {
        good.iter().map(|(k, v)| if *k == text(key) { (k.clone(), value.clone()) } else { (k.clone(), v.clone()) }).collect()
    };
    let without = |key: &str| -> Vec<(Value, Value)> { good.iter().filter(|(k, _)| *k != text(key)).cloned().collect() };
    let pcrs_with = |index: u64, value: Vec<u8>| -> Value {
        let Some((_, Value::Map(pcrs))) = good.iter().find(|(k, _)| *k == text("pcrs")) else { panic!() };
        let mut pcrs = pcrs.clone();
        pcrs.retain(|(i, _)| *i != Value::Integer(index.into()));
        pcrs.push((Value::Integer(index.into()), Value::Bytes(value)));
        Value::Map(pcrs)
    };
    let cases: Vec<(&str, Vec<(Value, Value)>)> = vec![
        ("digest SHA256", replaced("digest", text("SHA256"))),
        ("PCR of 32 bytes", replaced("pcrs", pcrs_with(1, vec![0x11; 32]))),
        ("PCR index 32", replaced("pcrs", pcrs_with(32, vec![0; 48]))),
        ("missing PCR2", replaced("pcrs", {
            let Some((_, Value::Map(pcrs))) = good.iter().find(|(k, _)| *k == text("pcrs")) else { panic!() };
            Value::Map(pcrs.iter().filter(|(i, _)| *i != Value::Integer(2.into())).cloned().collect())
        })),
        ("missing module_id", without("module_id")),
        ("missing cabundle", without("cabundle")),
        ("empty cabundle", replaced("cabundle", Value::Array(vec![]))),
        ("timestamp as text", replaced("timestamp", text("1800000000000"))),
        ("negative timestamp", replaced("timestamp", Value::Integer((-1).into()))),
        ("user_data as text", replaced("user_data", text("binding"))),
        ("unknown field", [good.clone(), vec![(text("extra"), Value::Null)]].concat()),
        ("repeated field", [good.clone(), vec![(text("nonce"), Value::Null)]].concat()),
    ];
    for (name, entries) in cases {
        assert_eq!(code(verifier.verify(&signed_payload(&pki, entries), NOW)), ErrorCode::InvalidRequest, "{name}");
    }

    let document = pki.document(&fields());
    let Value::Array(items) = ciborium::de::from_reader::<Value, _>(&document[..]).unwrap() else { panic!() };
    let rebuild = |items: Vec<Value>| cbor(&Value::Array(items));
    // ES256 in the protected header, or an extra header parameter.
    for header in [
        Value::Map(vec![(Value::Integer(1.into()), Value::Integer((-7).into()))]),
        Value::Map(vec![(Value::Integer(1.into()), Value::Integer((-35).into())), (Value::Integer(4.into()), Value::Bytes(b"kid".to_vec()))]),
    ] {
        let mut changed = items.clone();
        changed[0] = Value::Bytes(cbor(&header));
        assert_eq!(code(verifier.verify(&rebuild(changed), NOW)), ErrorCode::InvalidRequest);
    }
    // Three items, another tag, trailing bytes, a short signature.
    assert_eq!(code(verifier.verify(&rebuild(items[..3].to_vec()), NOW)), ErrorCode::InvalidRequest);
    assert_eq!(code(verifier.verify(&cbor(&Value::Tag(98, Box::new(Value::Array(items.clone())))), NOW)), ErrorCode::InvalidRequest);
    assert_eq!(code(verifier.verify(&[document.clone(), vec![0]].concat(), NOW)), ErrorCode::InvalidRequest);
    let mut short = items.clone();
    short[3] = Value::Bytes(vec![1; 64]);
    assert_eq!(code(verifier.verify(&rebuild(short), NOW)), ErrorCode::InvalidSignature);
    // Any change to a signed payload byte breaks the signature.
    let Value::Bytes(payload) = &items[2] else { panic!() };
    let mut changed_payload = items.clone();
    let mut bytes = payload.clone();
    let pcr_byte = bytes.windows(48).position(|w| w == PCR1).unwrap();
    bytes[pcr_byte] ^= 1;
    changed_payload[2] = Value::Bytes(bytes);
    assert_eq!(code(verifier.verify(&rebuild(changed_payload), NOW)), ErrorCode::InvalidSignature);
    assert_eq!(code(verifier.verify(b"", NOW)), ErrorCode::InvalidRequest);
}

#[test]
fn pem_and_der_roots_pin_the_same_certificate() {
    let pki = pki();
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        base64_lines(&pki.root_der)
    );
    let from_pem = NitroVerifier::with_root_pem(pem.as_bytes()).unwrap();
    assert_eq!(from_pem.root_der(), pki.root_der.as_slice());
    from_pem.verify(&pki.document(&fields()), NOW).unwrap();
    assert_eq!(code(NitroVerifier::with_root_der(b"not a certificate").map(|_| ())), ErrorCode::InvalidRequest);
}

fn base64_lines(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8) | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..4 {
            out.push(if i <= chunk.len() { ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    out.as_bytes().chunks(64).map(|l| std::str::from_utf8(l).unwrap()).collect::<Vec<_>>().join("\n")
}
