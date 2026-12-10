//! # EVM wallet signatures (EIP-191 `personal_sign`)
//!
//! **Not audited; never use with real funds.**
//!
//! An EVM super wallet `W` is an externally owned account. It signs with
//! `personal_sign` (EIP-191 version `0x45`) in two places:
//!
//! * The enrollment message `M(W)`, twice, when the user's share source is
//!   the wallet signature. [`share_secret_from_evm_wallet`] checks both
//!   signatures and returns the share secret.
//! * The registration statement that ETO records. ETO checks that signature
//!   itself, with the rules of [`verify_personal_sign`].
//!
//! [`verify_personal_sign`] accepts a signature only when all of these hold:
//!
//! * It is 65 bytes `r || s || v`, and `v` is 27 or 28 (27 plus the y parity
//!   of the nonce point). Other values, such as 0, 1 or an EIP-155 value, are
//!   refused and not converted, so a signature has one accepted encoding.
//! * `r` and `s` are in `[1, n-1]`, and `s <= n/2` (low `s`, EIP-2). The
//!   high-`s` twin `(r, n-s, v xor 1)` of a valid signature is refused.
//! * The key recovered from [`personal_sign_hash`] of the message verifies
//!   the signature, and the last 20 bytes of `keccak256` of its 64-byte
//!   uncompressed point are `W`'s address.
//!
//! Every refusal is `ErrorCode::InvalidSignature`.
//!
//! ETO's registration verifier has the same rules. `tests/vectors/eip191.json`
//! lists signatures with this verifier's verdict, for verifiers outside OIC
//! to replay. ETO's verifier, compiled from ETO's source, gave the same
//! verdicts on 2026-12-06, and `reference.py` re-derives them with a
//! hand-written Keccak and hand-written curve arithmetic.
//!
//! For the wallet share source, the share secret is the signature bytes. A
//! deterministic signer (RFC 6979, which common EVM wallets use) returns the
//! same 65 bytes each time it signs `M(W)`. A signer that draws a fresh nonce
//! for each signature (a hedged or a threshold signer) returns different
//! bytes, and `ShareSecret::from_wallet_signatures` refuses them.
//!
//! Smart-contract wallets (ERC-1271, and ERC-6492 for a wallet that is not
//! deployed yet) are not covered: their check needs the wallet contract's
//! state.

use k256::ecdsa::signature::hazmat::PrehashVerifier;
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use k256::elliptic_curve::scalar::IsHigh;
use oic_crypto_provider::{RootId, ShareSecret};
use oic_domain_types::{OicError, OicResult};
use sha3::{Digest, Keccak256};
use std::fmt::Write;

/// Length of an EVM address.
pub const ADDRESS_LEN: usize = 20;
/// Length of a `personal_sign` signature `r || s || v`.
pub const SIGNATURE_LEN: usize = 65;

/// The EIP-191 version `0x45` hash that `personal_sign` signs:
/// `keccak256("\x19Ethereum Signed Message:\n" || len || message)`, with the
/// byte length of `message` in decimal ASCII.
pub fn personal_sign_hash(message: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(b"\x19Ethereum Signed Message:\n");
    hasher.update(message.len().to_string().as_bytes());
    hasher.update(message);
    hasher.finalize().into()
}

/// The address of the key that made `signature` over `message`.
fn recover(message: &[u8], signature: &[u8]) -> OicResult<[u8; ADDRESS_LEN]> {
    if signature.len() != SIGNATURE_LEN {
        return Err(OicError::invalid_signature(
            "personal_sign signature must be 65 bytes r || s || v",
        ));
    }
    let y_odd = match signature[64] {
        27 => false,
        28 => true,
        _ => {
            return Err(OicError::invalid_signature(
                "personal_sign v must be 27 or 28",
            ))
        }
    };
    let sig = Signature::from_slice(&signature[..64])
        .map_err(|_| OicError::invalid_signature("personal_sign r and s must be in [1, n-1]"))?;
    if bool::from(sig.s().is_high()) {
        return Err(OicError::invalid_signature(
            "personal_sign s must be at most n/2 (EIP-2)",
        ));
    }
    let hash = personal_sign_hash(message);
    // recover_from_prehash (ecdsa 0.17) does not check the signature against
    // the key it returns.
    let key = VerifyingKey::recover_from_prehash(&hash, &sig, RecoveryId::new(y_odd, false))
        .map_err(|_| OicError::invalid_signature("personal_sign signature recovers no key"))?;
    key.verify_prehash(&hash, &sig)
        .map_err(|_| OicError::invalid_signature("personal_sign signature does not verify"))?;
    let point = key.to_sec1_point(false);
    let digest: [u8; 32] = Keccak256::digest(&point.as_bytes()[1..]).into();
    let mut address = [0u8; ADDRESS_LEN];
    address.copy_from_slice(&digest[32 - ADDRESS_LEN..]);
    Ok(address)
}

/// Check that `W` at `address` signed `message` with `personal_sign`. See the
/// module documentation for the rules. Refuses (`InvalidSignature`) every
/// signature that breaks one of them.
pub fn verify_personal_sign(
    address: &[u8; ADDRESS_LEN],
    message: &[u8],
    signature: &[u8],
) -> OicResult<()> {
    if recover(message, signature)? == *address {
        Ok(())
    } else {
        Err(OicError::invalid_signature(
            "personal_sign signature is not from this address",
        ))
    }
}

/// Root id of an EVM wallet: [`RootId::from_canonical_address`] of its
/// lowercase `0x` hex address.
pub fn evm_root_id(address: &[u8; ADDRESS_LEN]) -> OicResult<RootId> {
    let mut canonical = String::with_capacity(2 + 2 * ADDRESS_LEN);
    canonical.push_str("0x");
    for byte in address {
        write!(canonical, "{byte:02x}").map_err(|_| OicError::internal("formatting an address"))?;
    }
    RootId::from_canonical_address(&canonical)
}

/// Wallet share source for an EVM wallet `W`: checks both `personal_sign`
/// signatures of `M(W)` with [`verify_personal_sign`], then calls
/// `ShareSecret::from_wallet_signatures`, which refuses two different
/// signatures (`InvalidRequest`). The EVM counterpart of
/// `oic_crypto_provider_frost_ed25519::user_share::share_secret_from_ed25519_wallet`.
pub fn share_secret_from_evm_wallet(
    address: &[u8; ADDRESS_LEN],
    message: &[u8],
    first: &[u8],
    second: &[u8],
) -> OicResult<ShareSecret> {
    for signature in [first, second] {
        verify_personal_sign(address, message, signature)?;
    }
    ShareSecret::from_wallet_signatures(first, second)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secp256k1::UserShareKey;
    use k256::elliptic_curve::PrimeField;
    use k256::{FieldBytes, NonZeroScalar, Scalar};
    use oic_crypto_provider::enrollment_message;
    use oic_domain_types::ErrorCode;
    use rand_chacha::ChaCha20Rng;
    use rand_core::{RngCore, SeedableRng};

    /// Foundry cast 1.5.1 on M(W) of Anvil account 0 ([`m_w`]): `cast
    /// hash-message`, and `cast wallet sign` with account 0's key.
    const CAST_HASH_OF_M_W: &str =
        "b9164068a01b7754be71a8d60f29b975cc93c2ffa4f172548bf09d14aa7da3f7";
    const CAST_SIGNATURE_OF_M_W: &str = "c0210c73339c1beb901a2541a443b79fc96cfad46a042e71286590be76a5964804006a90db19910d60f7752fda8c2e6d189b651be2fc08929c4b8a9bad21d8fc1c";
    /// `SHA-256("SW/root/v1" || "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266")`,
    /// the root id of Anvil account 0. `reference.py` derives it too.
    const ANVIL_0_ROOT_ID: &str =
        "3f9dcd77590b8265629ce9a5ffd556fdee398bde44127317c9d0366680258749";
    const VECTORS_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/eip191.json");
    /// The secp256k1 group order `n`.
    const ORDER: &str = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";
    /// Anvil's (and Hardhat's) public test accounts 0 and 1: private key, address.
    const ANVIL: [(&str, &str); 2] = [
        (
            "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
            "f39fd6e51aad88f6f4ce6ab8827279cfffb92266",
        ),
        (
            "59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
            "70997970c51812dc3a010c7d01b50e0d17dc79c8",
        ),
    ];

    fn bytes<const N: usize>(hex_text: &str) -> [u8; N] {
        hex::decode(hex_text).unwrap().try_into().unwrap()
    }

    fn secret_key(account: usize) -> NonZeroScalar {
        NonZeroScalar::try_from(&bytes::<32>(ANVIL[account].0)[..]).unwrap()
    }

    fn address(account: usize) -> [u8; ADDRESS_LEN] {
        bytes(ANVIL[account].1)
    }

    /// `r || s || (27 + y parity)` from a signature and its recovery id.
    fn encode(sig: &Signature, recovery: RecoveryId) -> [u8; SIGNATURE_LEN] {
        assert!(!recovery.is_x_reduced());
        let mut out = [0u8; SIGNATURE_LEN];
        out[..64].copy_from_slice(&sig.to_bytes());
        out[64] = 27 + u8::from(recovery.is_y_odd());
        out
    }

    /// A deterministic (RFC 6979) `personal_sign` signature, as common wallets make.
    fn sign(account: usize, message: &[u8]) -> [u8; SIGNATURE_LEN] {
        let key = k256::ecdsa::SigningKey::from(secret_key(account));
        let (sig, recovery) = key.sign_prehash_recoverable(&personal_sign_hash(message));
        encode(&sig, recovery)
    }

    /// A `personal_sign` signature with the nonce `k`, as a signer that draws a
    /// fresh nonce for each signature makes.
    fn sign_with_nonce(account: usize, k: u64, message: &[u8]) -> [u8; SIGNATURE_LEN] {
        let k = NonZeroScalar::new(Scalar::from(k)).unwrap();
        let (sig, recovery) =
            ecdsa::hazmat::sign_prehashed(&secret_key(account), &k, &personal_sign_hash(message))
                .unwrap();
        encode(&sig, recovery)
    }

    fn code(result: OicResult<()>) -> ErrorCode {
        result.unwrap_err().code
    }

    /// The other one of `v = 27` and `v = 28`.
    fn other_parity(v: u8) -> u8 {
        if v == 27 {
            28
        } else {
            27
        }
    }

    /// The signature with `s` replaced by `n - s` and the parity flipped: the
    /// same signature in its high-`s` encoding.
    fn high_s_twin(sig: &[u8; SIGNATURE_LEN]) -> [u8; SIGNATURE_LEN] {
        let s_bytes: [u8; 32] = sig[32..64].try_into().unwrap();
        let s = Scalar::from_repr(FieldBytes::from(s_bytes)).unwrap();
        let mut out = *sig;
        out[32..64].copy_from_slice(&(-s).to_bytes());
        out[64] = other_parity(sig[64]);
        out
    }

    fn with(
        sig: &[u8; SIGNATURE_LEN],
        f: impl Fn(&mut [u8; SIGNATURE_LEN]),
    ) -> [u8; SIGNATURE_LEN] {
        let mut out = *sig;
        f(&mut out);
        out
    }

    fn enrollment(account: usize) -> String {
        let address = format!("0x{}", ANVIL[account].1);
        enrollment_message(
            "singularity.example",
            "https://singularity.example",
            "Ethereum",
            &address,
            "1",
        )
        .unwrap()
    }

    /// M(W) of Anvil account 0: the base message of the refusal tests.
    fn m_w() -> Vec<u8> {
        enrollment(0).into_bytes()
    }

    /// Foundry cast's `personal_sign` signature of [`m_w`] by account 0.
    fn cast_signature() -> [u8; SIGNATURE_LEN] {
        bytes(CAST_SIGNATURE_OF_M_W)
    }

    /// protects=the EIP-191 hash: Foundry `cast hash-message` of M(W), of
    /// "hello world" and of the empty message; fails_when=the prefix, the
    /// decimal length or the hash function changes.
    #[test]
    fn personal_sign_hash_matches_eip191() {
        assert_eq!(hex::encode(personal_sign_hash(&m_w())), CAST_HASH_OF_M_W);
        assert_eq!(
            hex::encode(personal_sign_hash(b"hello world")),
            "d9eba16ed0ecae432b71fe008c98cc872bb4cc214d3220a36f365326cf807d68"
        );
        assert_eq!(
            hex::encode(personal_sign_hash(b"")),
            "5f35dce98ba4fba25530a026ed80b2cecdaa31091ba4958b99b52ea1d068adad"
        );
    }

    /// protects=agreement with EVM wallets: Foundry cast's signature of M(W)
    /// verifies; an RFC 6979 signer reproduces it byte for byte, as the wallet
    /// share source needs; W's root id is SHA-256 of "SW/root/v1" and its
    /// lowercase 0x address; fails_when=the hash, the recovery or the address
    /// check drifts from what EVM wallets do.
    #[test]
    fn foundry_cast_signature_of_m_w_verifies() {
        let w = address(0);
        verify_personal_sign(&w, &m_w(), &cast_signature()).unwrap();
        assert_eq!(sign(0, &m_w()), cast_signature());
        assert_eq!(evm_root_id(&w).unwrap().to_hex(), ANVIL_0_ROOT_ID);
    }

    /// protects=one accepted encoding per signature: v other than 27 or 28, and
    /// the high-s twin of a valid signature, are refused; fails_when=the v check
    /// or the low-s check is dropped or loosened.
    #[test]
    fn non_canonical_encodings_are_refused() {
        let w = address(0);
        let m = m_w();
        let sig = cast_signature();
        assert_eq!(sig[64], 28);
        for v in [0u8, 1, 26, 29, 37, 38, 255] {
            assert_eq!(
                code(verify_personal_sign(&w, &m, &with(&sig, |s| s[64] = v))),
                ErrorCode::InvalidSignature,
                "v = {v}"
            );
        }
        let twin = high_s_twin(&sig);
        assert_ne!(twin, sig);
        assert_eq!(
            code(verify_personal_sign(&w, &m, &twin)),
            ErrorCode::InvalidSignature
        );
        assert_eq!(high_s_twin(&twin), sig);
    }

    /// protects=the scalar range checks: r or s of zero, or not below n, and an
    /// r that is no x-coordinate on the curve; fails_when=a range check is
    /// dropped or recovery accepts a point it cannot decompress.
    #[test]
    fn out_of_range_scalars_are_refused() {
        let w = address(0);
        let m = m_w();
        let sig = cast_signature();
        let n: [u8; 32] = bytes(ORDER);
        let mut five = [0u8; 32];
        five[31] = 5;
        let cases: [(&str, [u8; SIGNATURE_LEN]); 5] = [
            ("r = 0", with(&sig, |s| s[..32].fill(0))),
            ("s = 0", with(&sig, |s| s[32..64].fill(0))),
            ("r = n", with(&sig, |s| s[..32].copy_from_slice(&n))),
            ("s = n", with(&sig, |s| s[32..64].copy_from_slice(&n))),
            (
                "no curve point has x = 5",
                with(&sig, |s| s[..32].copy_from_slice(&five)),
            ),
        ];
        for (name, bad) in cases {
            assert_eq!(
                code(verify_personal_sign(&w, &m, &bad)),
                ErrorCode::InvalidSignature,
                "{name}"
            );
        }
    }

    /// protects=the binding to the message and the address: a changed message, a
    /// flipped parity, another wallet's signature and another address are
    /// refused, while the other wallet's signature verifies for its own address;
    /// fails_when=the address comparison or the message hash is skipped.
    #[test]
    fn wrong_message_signer_or_address_is_refused() {
        let (w, other) = (address(0), address(1));
        let m = m_w();
        let sig = cast_signature();
        let mut changed = m.clone();
        changed[100] ^= 1;
        assert_eq!(
            code(verify_personal_sign(&w, &changed, &sig)),
            ErrorCode::InvalidSignature
        );
        assert_eq!(
            code(verify_personal_sign(
                &w,
                &m,
                &with(&sig, |s| s[64] = other_parity(s[64]))
            )),
            ErrorCode::InvalidSignature
        );
        let by_other = sign(1, &m);
        assert_eq!(
            code(verify_personal_sign(&w, &m, &by_other)),
            ErrorCode::InvalidSignature
        );
        verify_personal_sign(&other, &m, &by_other).unwrap();
        assert_eq!(
            code(verify_personal_sign(&other, &m, &sig)),
            ErrorCode::InvalidSignature
        );
    }

    /// protects=the length check; fails_when=a signature that is not 65 bytes is
    /// read or panics.
    #[test]
    fn signatures_that_are_not_65_bytes_are_refused() {
        let w = address(0);
        let sig = cast_signature();
        let long = [&sig[..], &[0u8]].concat();
        for bad in [&[][..], &sig[..64], &long[..]] {
            assert_eq!(
                code(verify_personal_sign(&w, &m_w(), bad)),
                ErrorCode::InvalidSignature,
                "{} bytes",
                bad.len()
            );
        }
    }

    /// protects=signing and verifying agree for any key and message length,
    /// including lengths of one, two and three decimal digits; fails_when=the
    /// length encoding, the recovery or the address derivation is wrong for some
    /// inputs.
    #[test]
    fn random_keys_and_messages_round_trip() {
        let mut rng = ChaCha20Rng::seed_from_u64(191);
        for round in 0..48 {
            let mut d = [0u8; 32];
            rng.fill_bytes(&mut d);
            let Ok(key) = k256::ecdsa::SigningKey::from_slice(&d) else {
                continue;
            };
            let mut message = vec![0u8; [0, 1, 9, 10, 99, 100, 135, 136, 137, 1000][round % 10]];
            rng.fill_bytes(&mut message);
            let (sig, recovery) = key.sign_prehash_recoverable(&personal_sign_hash(&message));
            let sig = encode(&sig, recovery);
            let point = key.verifying_key().to_sec1_point(false);
            let hash: [u8; 32] = Keccak256::digest(&point.as_bytes()[1..]).into();
            let address: [u8; ADDRESS_LEN] = hash[12..].try_into().unwrap();
            verify_personal_sign(&address, &message, &sig).unwrap();
            assert_eq!(
                code(verify_personal_sign(&address, &message, &high_s_twin(&sig))),
                ErrorCode::InvalidSignature
            );
        }
    }

    /// protects=the EVM wallet share source: two identical valid signatures of
    /// M(W) give the share secret (the signature bytes), from which the user
    /// share derives; two different valid signatures (fresh nonces) are refused
    /// with InvalidRequest; a signature of another message or by another wallet
    /// is refused with InvalidSignature; fails_when=either signature goes
    /// unchecked or different signatures are accepted.
    #[test]
    fn wallet_share_secret_needs_two_identical_valid_signatures() {
        let w = address(0);
        let m = enrollment(0);
        let first = sign(0, m.as_bytes());
        assert_eq!(sign(0, m.as_bytes()), first);
        let secret = share_secret_from_evm_wallet(&w, m.as_bytes(), &first, &first).unwrap();
        assert_eq!(secret.as_bytes(), &first[..]);
        let root = evm_root_id(&w).unwrap();
        UserShareKey::derive(&root, &secret)
            .unwrap()
            .register(&root, &mut ChaCha20Rng::seed_from_u64(3))
            .unwrap()
            .verify()
            .unwrap();

        let (hedged_a, hedged_b) = (
            sign_with_nonce(0, 7, m.as_bytes()),
            sign_with_nonce(0, 8, m.as_bytes()),
        );
        verify_personal_sign(&w, m.as_bytes(), &hedged_a).unwrap();
        verify_personal_sign(&w, m.as_bytes(), &hedged_b).unwrap();
        let err = share_secret_from_evm_wallet(&w, m.as_bytes(), &hedged_a, &hedged_b).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidRequest);

        let other_message = sign(0, b"another message");
        for (a, b) in [(&first, &other_message), (&other_message, &first)] {
            let err = share_secret_from_evm_wallet(&w, m.as_bytes(), a, b).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidSignature);
        }
        let by_other = sign(1, m.as_bytes());
        let err = share_secret_from_evm_wallet(&w, m.as_bytes(), &by_other, &by_other).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidSignature);
        let err = share_secret_from_evm_wallet(
            &w,
            m.as_bytes(),
            &high_s_twin(&first),
            &high_s_twin(&first),
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidSignature);
    }

    type Case = (
        &'static str,
        [u8; ADDRESS_LEN],
        Vec<u8>,
        [u8; SIGNATURE_LEN],
        &'static str,
    );

    fn verdict(result: OicResult<()>) -> &'static str {
        match result {
            Ok(()) => "accept",
            Err(e) if e.code == ErrorCode::InvalidSignature => "InvalidSignature",
            Err(e) => panic!("unexpected refusal {e:?}"),
        }
    }

    /// Every vector, with the verdict its author expects. All signatures are 65
    /// bytes, so a verifier that takes arrays can run every case.
    fn eip191_vectors() -> serde_json::Value {
        let (w, other) = (address(0), address(1));
        let m = m_w();
        let m_other = enrollment(1).into_bytes();
        let sig = cast_signature();
        assert_eq!(sign(0, &m), sig);
        assert_eq!(sig[64], 28);
        let n: [u8; 32] = bytes(ORDER);
        let mut five = [0u8; 32];
        five[31] = 5;
        let mut changed = m.clone();
        changed[100] ^= 1;
        let digits = b"0123456789".to_vec();
        #[rustfmt::skip]
        let cases: Vec<Case> = vec![
            ("W signs its enrollment message M(W) (RFC 6979; Foundry cast gives the same bytes)", w, m.clone(), sig, "accept"),
            ("W signs M(W) with another nonce (hedged signer)", w, m.clone(), sign_with_nonce(0, 7, &m), "accept"),
            ("a second wallet signs its own enrollment message", other, m_other.clone(), sign(1, &m_other), "accept"),
            ("W signs the empty message", w, Vec::new(), sign(0, b""), "accept"),
            ("W signs a 10-byte message (two-digit length)", w, digits.clone(), sign(0, &digits), "accept"),
            ("high-s twin (n - s, parity flipped)", w, m.clone(), high_s_twin(&sig), "InvalidSignature"),
            ("v = 0", w, m.clone(), with(&sig, |s| s[64] = 0), "InvalidSignature"),
            ("v = 1", w, m.clone(), with(&sig, |s| s[64] = 1), "InvalidSignature"),
            ("v = 29", w, m.clone(), with(&sig, |s| s[64] = 29), "InvalidSignature"),
            ("v = 37 (EIP-155, chain 1)", w, m.clone(), with(&sig, |s| s[64] = 37), "InvalidSignature"),
            ("parity flipped (v = 27)", w, m.clone(), with(&sig, |s| s[64] = 27), "InvalidSignature"),
            ("r = 0", w, m.clone(), with(&sig, |s| s[..32].fill(0)), "InvalidSignature"),
            ("s = 0", w, m.clone(), with(&sig, |s| s[32..64].fill(0)), "InvalidSignature"),
            ("r = n", w, m.clone(), with(&sig, |s| s[..32].copy_from_slice(&n)), "InvalidSignature"),
            ("s = n", w, m.clone(), with(&sig, |s| s[32..64].copy_from_slice(&n)), "InvalidSignature"),
            ("no curve point has x = r (r = 5)", w, m.clone(), with(&sig, |s| s[..32].copy_from_slice(&five)), "InvalidSignature"),
            ("M(W) changed in one byte", w, changed, sig, "InvalidSignature"),
            ("signed by another wallet", w, m.clone(), sign(1, &m), "InvalidSignature"),
            ("W's signature checked against another address", other, m, sig, "InvalidSignature"),
        ];
        let signatures: Vec<serde_json::Value> = cases
            .into_iter()
            .map(|(name, address, message, signature, expected)| {
                assert_eq!(
                    verdict(verify_personal_sign(&address, &message, &signature)),
                    expected,
                    "{name}"
                );
                serde_json::json!({
                    "name": name,
                    "address": hex::encode(address),
                    "message": hex::encode(&message),
                    "signature": hex::encode(signature),
                    "verdict": expected,
                })
            })
            .collect();
        serde_json::json!({
            "about": "EIP-191 personal_sign vectors of oic-user-share: (address, message, 65-byte signature r || s || v) with the verdict of verify_personal_sign. Regenerate with OIC_REGENERATE_VECTORS=1 cargo test -p oic-user-share eip191_vectors; check independently with reference.py.",
            "signatures": signatures,
        })
    }

    /// protects=the pinned vectors that outside verifiers check against this
    /// crate; fails_when=a verdict or a signing helper changes. Set
    /// `OIC_REGENERATE_VECTORS=1` to rewrite the file after a deliberate change.
    #[test]
    fn eip191_vectors_match_the_pinned_file() {
        let text = serde_json::to_string_pretty(&eip191_vectors()).unwrap() + "\n";
        if std::env::var("OIC_REGENERATE_VECTORS").as_deref() == Ok("1") {
            std::fs::write(VECTORS_PATH, &text).unwrap();
            return;
        }
        let pinned = std::fs::read_to_string(VECTORS_PATH).unwrap_or_default();
        assert!(pinned == text, "{VECTORS_PATH} is stale; run `OIC_REGENERATE_VECTORS=1 cargo test -p oic-user-share eip191_vectors` and review the diff");
    }
}
