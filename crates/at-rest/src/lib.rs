//! Authenticated encryption for Class C records at rest (RFC 0003 §8.1:
//! intents, candidates, evidence, approval grants "encrypted at rest").
//!
//! How to use it:
//!
//! 1. Provision one 32-byte key per node and store it mode 0600 with
//!    [`AtRestKey::create`]; load it at startup with [`AtRestKey::load`],
//!    which refuses a key file that group or other can read.
//! 2. Pick a fixed purpose label per store, such as
//!    `"OIC/AT_REST/authority-snapshot/v1"`. The label is authenticated, so a
//!    sealed record from one store does not open as another store's record.
//! 3. Write [`seal`]`(key, purpose, plaintext)`; read with
//!    [`open`]`(key, purpose, bytes)`. [`is_sealed`] tells a sealed file from a
//!    legacy plaintext one so a store can refuse to read sealed data without a
//!    key.
//!
//! [`open`] fails with `RecoveryRequired` on a wrong key, wrong purpose, or
//! any modified byte; it never returns unauthenticated plaintext. The cipher
//! is XChaCha20-Poly1305 with a random 24-byte nonce per record. The key is
//! not a signing key and is distinct from every other node key (R10).
//!
//! Shown by the example below and by the unit tests in this file:
//! `sealed_records_hide_plaintext_and_refuse_tampering_wrong_key_and_wrong_purpose`
//! (seal/open/tamper/wrong key/wrong purpose) and
//! `key_files_are_private_never_overwritten_and_round_trip` (key files).
//!
//! ```
//! let key = oic_at_rest::AtRestKey::from_bytes([7; 32]);
//! let sealed = oic_at_rest::seal(&key, "OIC/AT_REST/example/v1", b"intent bytes").unwrap();
//! assert!(oic_at_rest::is_sealed(&sealed));
//! assert_eq!(oic_at_rest::open(&key, "OIC/AT_REST/example/v1", &sealed).unwrap(), b"intent bytes");
//! assert!(oic_at_rest::open(&key, "OIC/AT_REST/other/v1", &sealed).is_err());
//! ```

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use oic_domain_types::{ErrorCode, OicError, OicResult};
use rand::RngCore as _;
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;
use zeroize::Zeroizing;

/// Leading bytes of every sealed record. Use [`is_sealed`] rather than
/// comparing against this directly; a matching prefix alone does not mean the
/// record opens.
pub const MAGIC: &[u8; 12] = b"OIC/SEALED\x00\x01";
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;

/// A 32-byte at-rest encryption key. `Debug` is redacted and the bytes are
/// wiped on drop.
///
/// Get one with [`AtRestKey::create`] (new node), [`AtRestKey::load`]
/// (restart), or [`AtRestKey::from_bytes`] (tests and callers that already
/// hold key bytes), then pass it to [`seal`] and [`open`].
#[derive(Clone)]
pub struct AtRestKey(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for AtRestKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AtRestKey([REDACTED])")
    }
}

impl AtRestKey {
    /// Wrap key bytes the caller already holds, such as a fixed test key.
    /// Never fails and does not touch the filesystem; production nodes use
    /// [`AtRestKey::create`] and [`AtRestKey::load`] instead.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Generate a fresh random key and write it to `path` with mode 0600.
    /// Refuses (`Conflict`) if the file already exists, so a running node's
    /// key is never overwritten. Write or `fsync` failures return
    /// `Internal`. See `key_files_are_private_never_overwritten_and_round_trip`.
    pub fn create(path: impl AsRef<Path>) -> OicResult<Self> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(bytes.as_mut());
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| OicError::new(ErrorCode::Conflict, format!("at-rest key not created: {}", e.kind())))?;
        file.write_all(bytes.as_ref())
            .and_then(|_| file.sync_all())
            .map_err(|e| OicError::internal(format!("at-rest key write failed: {}", e.kind())))?;
        Ok(Self(bytes))
    }

    /// Load a key written by [`AtRestKey::create`]. Refuses a file that is
    /// not exactly 32 bytes or that group/other may access (`InvalidRequest`);
    /// a missing or unreadable file returns `RecoveryRequired`. See
    /// `key_files_are_private_never_overwritten_and_round_trip`.
    pub fn load(path: impl AsRef<Path>) -> OicResult<Self> {
        let path = path.as_ref();
        let metadata = std::fs::metadata(path).map_err(|e| OicError::new(ErrorCode::RecoveryRequired, format!("at-rest key unreadable: {}", e.kind())))?;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(OicError::invalid_request("at-rest key file must not be readable by group or other"));
        }
        let bytes = Zeroizing::new(std::fs::read(path).map_err(|e| OicError::new(ErrorCode::RecoveryRequired, format!("at-rest key unreadable: {}", e.kind())))?);
        let key: [u8; 32] = bytes.as_slice().try_into().map_err(|_| OicError::invalid_request("at-rest key must be 32 bytes"))?;
        Ok(Self::from_bytes(key))
    }
}

/// Whether `bytes` starts like a sealed record (it may still fail [`open`]).
/// A store calls this on read to tell sealed data from legacy plaintext, and
/// refuses sealed data when it has no key.
pub fn is_sealed(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
}

/// Encrypt and authenticate `plaintext` under `key`, binding `purpose`.
/// Output: `MAGIC || nonce(24) || ciphertext || tag(16)`.
///
/// Use one fixed `purpose` per store (for example
/// `"OIC/AT_REST/authority-snapshot/v1"`); the same label must be passed to
/// [`open`]. Each call draws a fresh random nonce, so sealing the same
/// plaintext twice gives different bytes. Returns `Internal` only if the
/// cipher fails.
pub fn seal(key: &AtRestKey, purpose: &str, plaintext: &[u8]) -> OicResult<Vec<u8>> {
    let mut nonce = [0u8; NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let cipher = XChaCha20Poly1305::new(key.0.as_ref().into());
    let ciphertext = cipher
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: plaintext, aad: purpose.as_bytes() })
        .map_err(|_| OicError::internal("at-rest encryption failed"))?;
    let mut out = Vec::with_capacity(MAGIC.len() + NONCE_LEN + ciphertext.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt a record written by [`seal`] with the same key and purpose.
/// Any mismatch or modification returns `RecoveryRequired`, as does input
/// that is not sealed or is shorter than a header plus tag. It never returns
/// unauthenticated plaintext. See the crate example and
/// `sealed_records_hide_plaintext_and_refuse_tampering_wrong_key_and_wrong_purpose`.
pub fn open(key: &AtRestKey, purpose: &str, sealed: &[u8]) -> OicResult<Vec<u8>> {
    let failed = || OicError::new(ErrorCode::RecoveryRequired, "sealed record does not open with this key and purpose");
    if !is_sealed(sealed) || sealed.len() < MAGIC.len() + NONCE_LEN + TAG_LEN {
        return Err(failed());
    }
    let (nonce, ciphertext) = sealed[MAGIC.len()..].split_at(NONCE_LEN);
    XChaCha20Poly1305::new(key.0.as_ref().into())
        .decrypt(XNonce::from_slice(nonce), Payload { msg: ciphertext, aad: purpose.as_bytes() })
        .map_err(|_| failed())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_records_hide_plaintext_and_refuse_tampering_wrong_key_and_wrong_purpose() {
        let key = AtRestKey::from_bytes([1; 32]);
        let plaintext = b"counterparty=acme amount=1000000";
        let sealed = seal(&key, "OIC/AT_REST/test/v1", plaintext).unwrap();
        assert!(!sealed.windows(4).any(|w| w == b"acme"), "plaintext leaked into sealed bytes");
        assert_ne!(sealed, seal(&key, "OIC/AT_REST/test/v1", plaintext).unwrap(), "nonce must differ per record");
        assert_eq!(open(&key, "OIC/AT_REST/test/v1", &sealed).unwrap(), plaintext);
        for i in [0, MAGIC.len(), MAGIC.len() + NONCE_LEN, sealed.len() - 1] {
            let mut tampered = sealed.clone();
            tampered[i] ^= 1;
            assert_eq!(open(&key, "OIC/AT_REST/test/v1", &tampered).unwrap_err().code, ErrorCode::RecoveryRequired, "byte {i}");
        }
        assert!(open(&AtRestKey::from_bytes([2; 32]), "OIC/AT_REST/test/v1", &sealed).is_err());
        assert!(open(&key, "OIC/AT_REST/other/v1", &sealed).is_err());
        assert!(open(&key, "OIC/AT_REST/test/v1", &sealed[..MAGIC.len() + NONCE_LEN]).is_err());
        assert!(!is_sealed(plaintext));
    }

    #[test]
    fn key_files_are_private_never_overwritten_and_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("storage.key");
        let created = AtRestKey::create(&path).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(AtRestKey::create(&path).unwrap_err().code, ErrorCode::Conflict);
        let loaded = AtRestKey::load(&path).unwrap();
        let sealed = seal(&created, "p", b"x").unwrap();
        assert_eq!(open(&loaded, "p", &sealed).unwrap(), b"x");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(AtRestKey::load(&path).unwrap_err().code, ErrorCode::InvalidRequest);
        let short = dir.path().join("short.key");
        std::fs::write(&short, [0; 31]).unwrap();
        std::fs::set_permissions(&short, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(AtRestKey::load(&short).unwrap_err().code, ErrorCode::InvalidRequest);
    }
}
