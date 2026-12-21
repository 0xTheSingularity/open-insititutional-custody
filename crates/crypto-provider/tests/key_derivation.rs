//! D112 child-key vectors (`tests/vectors/key_derivation_v1.json`). Each
//! root is recomputed from its synthetic secret, and each child is checked
//! against `(x + t)·G` computed here, not only against `X + t·G` in the code
//! under test. The roots are K01's: uvm's
//! `runtime/src/cap/enrollment_fixture/reference.py` (uvm `8cb4272`, by the
//! same author) recomputes the root, digest, tweak and child of every vector.
//! Regenerate: `OIC_WRITE_VECTORS=1 cargo test -p oic-crypto-provider --test key_derivation`.

use curve25519_dalek::edwards::EdwardsPoint;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::elliptic_curve::PrimeField;
use oic_crypto_provider::*;
use oic_domain_types::*;
use serde_json::{json, Value};

const PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/key_derivation_v1.json");

/// (curve, network, purpose) for every role and network K01's roster uses.
const CASES: &[(&str, &str, &str)] = &[
    ("secp256k1", "evm-1", PURPOSE_EVM_EXECUTOR),
    ("secp256k1", "evm-8453", PURPOSE_EVM_EXECUTOR),
    ("secp256k1", "evm-11155111", PURPOSE_EVM_EXECUTOR),
    ("ed25519", "solana-mainnet", PURPOSE_SOLANA_EXECUTOR),
    ("ed25519", "solana-devnet", PURPOSE_SOLANA_EXECUTOR),
    ("ed25519", "uvm-r0-isolated", PURPOSE_INVOCATION_LEAF),
];

/// K01's `fill`: 32 bytes counting up from `start`.
fn fill(start: u8) -> [u8; 32] {
    std::array::from_fn(|i| start.wrapping_add(i as u8))
}

/// The synthetic root secret of a curve and its public key `x·G`, with the
/// secret read in the curve's scalar byte order.
fn root(curve: &str) -> ([u8; 32], PublicKey) {
    if curve == "secp256k1" {
        let secret = fill(0x06);
        let x = k256::SecretKey::from_slice(&secret).unwrap();
        (secret, PublicKey { scheme: SchemeId::EcdsaSecp256k1Keccak256Prehashed, bytes: Bytes(x.public_key().to_encoded_point(true).as_bytes().to_vec()) })
    } else {
        let secret = fill(0x07);
        let x = curve25519_dalek::Scalar::from_bytes_mod_order(secret);
        (secret, PublicKey { scheme: SchemeId::Ed25519Pure, bytes: Bytes(EdwardsPoint::mul_base(&x).compress().to_bytes().to_vec()) })
    }
}

/// `(x + t)·G`, computed without the code under test's point addition.
fn expected_child(curve: &str, secret: &[u8; 32], tweak: &[u8; 32]) -> Vec<u8> {
    if curve == "secp256k1" {
        let x: k256::Scalar = *k256::SecretKey::from_slice(secret).unwrap().to_nonzero_scalar();
        let t = Option::<k256::Scalar>::from(k256::Scalar::from_repr((*tweak).into())).unwrap();
        let p = (k256::ProjectivePoint::GENERATOR * (x + t)).to_affine();
        p.to_encoded_point(true).as_bytes().to_vec()
    } else {
        let x = curve25519_dalek::Scalar::from_bytes_mod_order(*secret);
        let t = Option::<curve25519_dalek::Scalar>::from(curve25519_dalek::Scalar::from_canonical_bytes(*tweak)).unwrap();
        EdwardsPoint::mul_base(&(x + t)).compress().to_bytes().to_vec()
    }
}

fn vectors() -> Value {
    let rows: Vec<Value> = CASES
        .iter()
        .map(|&(curve, network, purpose)| {
            let (secret, root) = root(curve);
            let d = KeyDerivation::new(NetworkId::new(network).unwrap(), purpose);
            let tweak = d.tweak(&root).unwrap();
            let child = d.child_public_key(&root).unwrap();
            assert_eq!(child.bytes.as_slice(), expected_child(curve, &secret, &tweak), "{network} {purpose}: X + t·G must equal (x + t)·G");
            json!({
                "curve": curve,
                "root_secret": hex::encode(secret),
                "root": hex::encode(root.bytes.as_slice()),
                "network": network,
                "purpose": purpose,
                "digest": hex::encode(d.digest(&root).unwrap()),
                "tweak": hex::encode(tweak),
                "child": hex::encode(child.bytes.as_slice()),
            })
        })
        .collect();
    json!({
        "domain": hex::encode(KEY_DERIVATION_DOMAIN),
        "note": "Synthetic roots; the secrets are in this file and protect nothing. digest = SHA-512(domain || lp(curve) || lp(root) || lp(network) || lp(purpose)), lp = u32le length prefix. tweak = digest mod n read big-endian for secp256k1 (32 bytes big-endian) and little-endian for ed25519 (32 bytes little-endian). child = root + tweak*G, compressed SEC1 or Ed25519 encoding. root_secret is read in the same byte order as the tweak.",
        "vectors": rows,
    })
}

#[test]
fn vectors_match_the_committed_file() {
    let got = vectors();
    if std::env::var_os("OIC_WRITE_VECTORS").is_some() {
        std::fs::write(PATH, serde_json::to_string_pretty(&got).unwrap() + "\n").unwrap();
    }
    let committed: Value = serde_json::from_str(&std::fs::read_to_string(PATH).unwrap()).unwrap();
    assert_eq!(got, committed);
}

#[test]
fn every_network_and_purpose_gets_its_own_child() {
    let mut seen = std::collections::BTreeSet::new();
    for &(curve, network, purpose) in CASES {
        let (_, root) = root(curve);
        let child = KeyDerivation::new(NetworkId::new(network).unwrap(), purpose).child_public_key(&root).unwrap();
        assert_ne!(child, root);
        assert!(seen.insert(child.bytes.as_slice().to_vec()), "{network} {purpose}");
    }
    // The same network under another purpose is another key.
    let (_, root) = root("ed25519");
    let a = KeyDerivation::new(NetworkId::new("solana-mainnet").unwrap(), PURPOSE_SOLANA_EXECUTOR).child_public_key(&root).unwrap();
    let b = KeyDerivation::new(NetworkId::new("solana-mainnet").unwrap(), PURPOSE_INVOCATION_LEAF).child_public_key(&root).unwrap();
    assert_ne!(a, b);
}

#[test]
fn refuses_bad_strings_roots_and_schemes() {
    let (_, secp) = root("secp256k1");
    let net = NetworkId::new("evm-1").unwrap();
    for purpose in ["", "evm executor", "évm-executor", &"p".repeat(129)] {
        let err = KeyDerivation::new(net.clone(), purpose).child_public_key(&secp).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidRequest, "{purpose:?}");
    }
    assert!(KeyDerivation::new(net.clone(), "p".repeat(128)).digest(&secp).is_ok());
    // A network built with `unchecked` is held to the same rule.
    let err = KeyDerivation::new(NetworkId::unchecked("evm 1"), PURPOSE_EVM_EXECUTOR).digest(&secp).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidRequest);

    let d = KeyDerivation::new(net, PURPOSE_EVM_EXECUTOR);
    let mut off_curve = secp.clone();
    off_curve.bytes = Bytes(vec![0x05; 33]);
    let identity_ed = PublicKey { scheme: SchemeId::Ed25519Pure, bytes: Bytes([&[1u8][..], &[0u8; 31]].concat()) };
    for root in [off_curve, identity_ed] {
        assert_eq!(d.child_public_key(&root).unwrap_err().code, ErrorCode::InvalidRequest);
    }
    // The uncompressed encoding of a valid root, and a 02-prefixed x that is
    // not on the curve, are refused before hashing; tweak goes through digest.
    let k = k256::PublicKey::from_sec1_bytes(secp.bytes.as_slice()).unwrap();
    let uncompressed = PublicKey { scheme: secp.scheme, bytes: Bytes(k.to_encoded_point(false).as_bytes().to_vec()) };
    let mut not_a_point = secp.clone();
    not_a_point.bytes = Bytes([&[2u8][..], &[0xff; 32]].concat());
    for root in [uncompressed, not_a_point] {
        assert_eq!(d.digest(&root).unwrap_err().code, ErrorCode::InvalidRequest);
        assert_eq!(d.tweak(&root).unwrap_err().code, ErrorCode::InvalidRequest);
    }
    let other = PublicKey { scheme: SchemeId::SchnorrBip340, bytes: secp.bytes.clone() };
    assert_eq!(d.digest(&other).unwrap_err().code, ErrorCode::UnsupportedCapability);
}
