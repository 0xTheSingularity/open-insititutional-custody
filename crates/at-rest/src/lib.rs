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
//! To keep the key inside a hardware token instead of a file, wrap a
//! [`KeyProtection`] backend (such as `oic_key_protection_pkcs11`, which
//! seals with AES-256-GCM inside a PKCS#11 token) with
//! [`AtRestKey::protected`]. Stores take the resulting `AtRestKey` unchanged;
//! [`seal`] then writes [`PROTECTED_MAGIC`] followed by the backend's output,
//! and the key bytes never enter this process. A record sealed by one kind
//! of key does not open with the other kind (`RecoveryRequired`).
//!
//! Not audited; never use with real funds.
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
#[cfg(unix)]
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;
use std::sync::Arc;
use zeroize::Zeroizing;

/// Leading bytes of every record sealed under a software [`AtRestKey`].
pub const MAGIC: &[u8; 12] = b"OIC/SEALED\x00\x01";
/// Leading bytes of every record sealed under [`AtRestKey::protected`]; the
/// rest is the [`KeyProtection`] backend's own output.
pub const PROTECTED_MAGIC: &[u8; 12] = b"OIC/SEALED\x00\x02";
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;

/// A backend that seals and opens bytes with a key it never hands out, such
/// as an AES key inside a PKCS#11 token.
///
/// How to implement it: `seal` must encrypt and authenticate `plaintext`
/// together with `aad`, using fresh randomness per call, and return bytes
/// that `open` with the same `aad` turns back into `plaintext`. `open` must
/// refuse (`RecoveryRequired`) any other `aad`, any modified byte, and output
/// of a different key; it never returns unauthenticated plaintext.
///
/// How to use it: pass an `Arc<dyn KeyProtection>` to
/// [`AtRestKey::protected`] for Class C stores, or to a crypto provider's
/// `with_key_protection` constructor for share sealing.
pub trait KeyProtection: Send + Sync {
    /// A public description of the backend and key, such as
    /// `pkcs11:token=node-0/key=share-sealing`, for errors and logs. Never
    /// contains secret material.
    fn describe(&self) -> String;
    /// Encrypt and authenticate `plaintext`, binding `aad`.
    fn seal(&self, aad: &[u8], plaintext: &[u8]) -> OicResult<Vec<u8>>;
    /// Reverse [`KeyProtection::seal`] for the same `aad`; refuse anything
    /// else with `RecoveryRequired`. Use `RecoveryRequired` only for a record
    /// that does not authenticate; report an operational failure (token
    /// removed, session lost) with another code such as
    /// `AuthorityUnavailable`.
    fn open(&self, aad: &[u8], sealed: &[u8]) -> OicResult<Zeroizing<Vec<u8>>>;
}

/// An at-rest encryption key: either 32 bytes in this process (wiped on
/// drop) or a handle to a [`KeyProtection`] backend that keeps its key
/// elsewhere. `Debug` is redacted.
#[derive(Clone)]
pub struct AtRestKey(Inner);

#[derive(Clone)]
enum Inner {
    Software(Zeroizing<[u8; 32]>),
    Protected(Arc<dyn KeyProtection>),
}

impl std::fmt::Debug for AtRestKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            Inner::Software(_) => f.write_str("AtRestKey([REDACTED])"),
            Inner::Protected(backend) => write!(f, "AtRestKey(protected: {})", backend.describe()),
        }
    }
}

impl AtRestKey {
    /// A software key from 32 bytes, for tests and for keys read from files.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Inner::Software(Zeroizing::new(bytes)))
    }

    /// A key that lives in `backend`: [`seal`] and [`open`] call the backend,
    /// so the key bytes never enter this process. Use it where a store takes
    /// an `AtRestKey`, for example
    /// `AtRestKey::protected(Arc::new(Pkcs11KeyProtection::open(&config)?))`.
    pub fn protected(backend: Arc<dyn KeyProtection>) -> Self {
        Self(Inner::Protected(backend))
    }

    /// Whether this key is a [`KeyProtection`] backend rather than bytes in memory.
    pub fn is_protected(&self) -> bool {
        matches!(self.0, Inner::Protected(_))
    }

    /// Generate a fresh random key and write it to `path` with mode 0600.
    /// Refuses (`Conflict`) if the file already exists, so a running node's
    /// key is never overwritten. Write or `fsync` failures return
    /// `Internal`. See `key_files_are_private_never_overwritten_and_round_trip`.
    pub fn create(path: impl AsRef<Path>) -> OicResult<Self> {
        #[cfg(not(unix))]
        return Err(unix_only(path.as_ref()));
        #[cfg(unix)]
        Self::create_file(path.as_ref())
    }

    /// The key is written and fsynced as `<path>.creating-<random>`, then
    /// hard-linked to `path` (which fails if `path` exists, so a key is never
    /// overwritten and of concurrent creates exactly one wins), then the
    /// directory is fsynced. `path` therefore never names a partly written
    /// key: a crash leaves no key or a whole one, and data sealed under it
    /// never outlives its directory entry. A staging file a crash left holds
    /// a key that was never published, so nothing was sealed under it.
    #[cfg(unix)]
    fn create_file(path: &Path) -> OicResult<Self> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(bytes.as_mut());
        let failed = |e: std::io::Error| OicError::internal(format!("at-rest key write failed: {}", e.kind()));
        // One staging name per call, so concurrent creates of one path never
        // write or publish each other's bytes.
        let mut nonce = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let mut staging = path.as_os_str().to_owned();
        staging.push(format!(".creating-{}", nonce.iter().map(|b| format!("{b:02x}")).collect::<String>()));
        let staging = std::path::PathBuf::from(staging);
        let mut file = std::fs::OpenOptions::new().create_new(true).write(true).mode(0o600).open(&staging).map_err(failed)?;
        file.write_all(bytes.as_ref()).and_then(|_| file.sync_all()).map_err(failed)?;
        drop(file);
        let linked = std::fs::hard_link(&staging, path);
        std::fs::remove_file(&staging).map_err(failed)?;
        linked.map_err(|e| OicError::new(ErrorCode::Conflict, format!("at-rest key not created: {}", e.kind())))?;
        sync_parent(path).map_err(failed)?;
        Ok(Self(Inner::Software(bytes)))
    }

    /// Load a key written by [`AtRestKey::create`]. Refuses a file that is
    /// not exactly 32 bytes or that group/other may access (`InvalidRequest`);
    /// a missing or unreadable file returns `RecoveryRequired`. See
    /// `key_files_are_private_never_overwritten_and_round_trip`.
    pub fn load(path: impl AsRef<Path>) -> OicResult<Self> {
        #[cfg(not(unix))]
        return Err(unix_only(path.as_ref()));
        #[cfg(unix)]
        Self::load_file(path.as_ref())
    }

    #[cfg(unix)]
    fn load_file(path: &Path) -> OicResult<Self> {
        let metadata = std::fs::metadata(path).map_err(|e| OicError::new(ErrorCode::RecoveryRequired, format!("at-rest key unreadable: {}", e.kind())))?;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(OicError::invalid_request("at-rest key file must not be readable by group or other"));
        }
        let bytes = Zeroizing::new(std::fs::read(path).map_err(|e| OicError::new(ErrorCode::RecoveryRequired, format!("at-rest key unreadable: {}", e.kind())))?);
        let key: [u8; 32] = bytes.as_slice().try_into().map_err(|_| OicError::invalid_request("at-rest key must be 32 bytes"))?;
        Ok(Self::from_bytes(key))
    }
}

/// How key files behave off Unix: they need Unix permissions (mode 0600,
/// and a load refuses a file group or other can read), so on other targets,
/// such as wasm32 for the super wallet device, [`AtRestKey::create`] and
/// [`AtRestKey::load`] refuse (`UnsupportedCapability`) instead of skipping
/// the permission check. Sealing with an in-memory key works everywhere.
/// Verify: cargo build -p oic-super-wallet-device --target wasm32-unknown-unknown
#[cfg(not(unix))]
fn unix_only(path: &Path) -> OicError {
    OicError::unsupported(format!("at-rest key file {} needs a Unix file system", path.display()))
}

/// Whether `bytes` starts like a sealed record of either kind (it may still
/// fail [`open`]).
pub fn is_sealed(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC) || bytes.starts_with(PROTECTED_MAGIC)
}

/// Software sealing used by a software [`AtRestKey`], also through its
/// [`KeyProtection`] implementation: `nonce(24) || ciphertext || tag(16)`.
fn software_seal(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> OicResult<Vec<u8>> {
    let mut nonce = [0u8; NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let ciphertext = XChaCha20Poly1305::new(key.into())
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: plaintext, aad })
        .map_err(|_| OicError::internal("at-rest encryption failed"))?;
    let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

fn software_open(key: &[u8; 32], aad: &[u8], sealed: &[u8]) -> OicResult<Zeroizing<Vec<u8>>> {
    if sealed.len() < NONCE_LEN + TAG_LEN {
        return Err(not_opened());
    }
    let (nonce, ciphertext) = sealed.split_at(NONCE_LEN);
    XChaCha20Poly1305::new(key.into())
        .decrypt(XNonce::from_slice(nonce), Payload { msg: ciphertext, aad })
        .map(Zeroizing::new)
        .map_err(|_| not_opened())
}

fn not_opened() -> OicError {
    OicError::new(ErrorCode::RecoveryRequired, "sealed record does not open with this key and purpose")
}

/// A software `AtRestKey` is itself a [`KeyProtection`] backend (XChaCha20-
/// Poly1305, output without [`MAGIC`]); a protected one forwards to its
/// backend. This lets a crypto provider take one `Arc<dyn KeyProtection>`
/// whether the key lives in a file or in a token.
impl KeyProtection for AtRestKey {
    fn describe(&self) -> String {
        match &self.0 {
            Inner::Software(_) => "software:xchacha20poly1305".into(),
            Inner::Protected(backend) => backend.describe(),
        }
    }

    fn seal(&self, aad: &[u8], plaintext: &[u8]) -> OicResult<Vec<u8>> {
        match &self.0 {
            Inner::Software(key) => software_seal(key, aad, plaintext),
            Inner::Protected(backend) => backend.seal(aad, plaintext),
        }
    }

    fn open(&self, aad: &[u8], sealed: &[u8]) -> OicResult<Zeroizing<Vec<u8>>> {
        match &self.0 {
            Inner::Software(key) => software_open(key, aad, sealed),
            Inner::Protected(backend) => backend.open(aad, sealed),
        }
    }
}

/// Encrypt and authenticate `plaintext` under `key`, binding `purpose`.
/// Output for a software key: `MAGIC || nonce(24) || ciphertext || tag(16)`;
/// for a protected key: `PROTECTED_MAGIC || backend output`.
pub fn seal(key: &AtRestKey, purpose: &str, plaintext: &[u8]) -> OicResult<Vec<u8>> {
    let magic: &[u8] = if key.is_protected() { PROTECTED_MAGIC } else { MAGIC };
    let sealed = KeyProtection::seal(key, purpose.as_bytes(), plaintext)?;
    let mut out = Vec::with_capacity(magic.len() + sealed.len());
    out.extend_from_slice(magic);
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// Decrypt a record written by [`seal`] with the same key and purpose.
/// Any mismatch or modification, or a record sealed by the other kind of
/// key, returns `RecoveryRequired`. A [`KeyProtection`] backend that fails
/// for another reason (a token or session failure) keeps its own error
/// code, so a caller never mistakes an unavailable key for a record that
/// does not authenticate.
pub fn open(key: &AtRestKey, purpose: &str, sealed: &[u8]) -> OicResult<Vec<u8>> {
    let magic: &[u8] = if key.is_protected() { PROTECTED_MAGIC } else { MAGIC };
    let rest = sealed.strip_prefix(magic).ok_or_else(not_opened)?;
    let plaintext = KeyProtection::open(key, purpose.as_bytes(), rest)
        .map_err(|error| if error.code == ErrorCode::RecoveryRequired { not_opened() } else { error })?;
    Ok(plaintext.to_vec())
}

/// One sealed record as a line of lowercase hex (no newline), for
/// append-only JSON-lines journals: a sealed record may contain `\n`, its
/// hex encoding never does, so a torn tail is still recognized by its
/// missing newline. Read it back with [`open_line`].
pub fn seal_line(key: &AtRestKey, purpose: &str, plaintext: &[u8]) -> OicResult<Vec<u8>> {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let sealed = seal(key, purpose, plaintext)?;
    let mut line = Vec::with_capacity(sealed.len() * 2);
    for byte in sealed {
        line.push(DIGITS[(byte >> 4) as usize]);
        line.push(DIGITS[(byte & 15) as usize]);
    }
    Ok(line)
}

/// Decrypt a line written by [`seal_line`] (without its newline). A line
/// that is not hex, such as a plaintext JSON record written before the
/// journal was sealed, or one that does not open under `key` and `purpose`,
/// is `RecoveryRequired`.
pub fn open_line(key: &AtRestKey, purpose: &str, line: &[u8]) -> OicResult<Vec<u8>> {
    let sealed = unhex(line).ok_or_else(|| {
        OicError::new(ErrorCode::RecoveryRequired, "journal line is not sealed (plaintext written before at-rest sealing?)")
    })?;
    open(key, purpose, &sealed)
}

/// Whether `line` starts like a [`seal_line`] line (the hex of a sealed
/// record's magic). Plaintext JSON never does, so a store can tell a line
/// written before sealing from a sealed one without trying the key.
pub fn is_sealed_line(line: &[u8]) -> bool {
    line.len() >= 2 * MAGIC.len() && unhex(&line[..2 * MAGIC.len()]).is_some_and(|prefix| is_sealed(&prefix))
}

fn unhex(line: &[u8]) -> Option<Vec<u8>> {
    if line.len() % 2 != 0 {
        return None;
    }
    let digit = |c: u8| (c as char).to_digit(16).filter(|_| !c.is_ascii_uppercase()).map(|d| d as u8);
    line.chunks(2).map(|pair| Some(digit(pair[0])? << 4 | digit(pair[1])?)).collect()
}

/// One-shot migration of a whole-file store written before sealing: seal
/// the file at `path` in place under `key` and `purpose`. Returns `true`
/// when it rewrote the file and `false` when the file was already sealed
/// and opens under `key`. Refuses (`RecoveryRequired`) a sealed file that
/// does not open, and `NotFound` a missing file.
///
/// Crash safety: the sealed bytes go to `<path>.sealing` (mode 0600), which
/// is fsynced and renamed over `path`, then the directory is fsynced. A
/// crash leaves either the old plaintext or the sealed file, never a mix,
/// and running the migration again finishes it. See
/// `in_place_sealing_is_atomic_idempotent_and_refuses_a_foreign_key`.
pub fn seal_file_in_place(path: impl AsRef<Path>, key: &AtRestKey, purpose: &str) -> OicResult<bool> {
    let path = path.as_ref();
    let bytes = std::fs::read(path).map_err(|e| file_error(path, e))?;
    if is_sealed(&bytes) {
        open(key, purpose, &bytes)?;
        // A rerun after a crash that renamed but did not sync the directory
        // reports success only once the rename is durable.
        sync_parent(path).map_err(|e| file_error(path, e))?;
        return Ok(false);
    }
    replace_file(path, &seal(key, purpose, &bytes)?)?;
    Ok(true)
}

/// One-shot migration of a JSON-lines journal written before sealing:
/// rewrite every complete plaintext line of `path` as a [`seal_line`] line.
/// A torn final line (no newline) was never acknowledged and is dropped,
/// as the journals' own open does. Lines that are already sealed must open
/// under `key` (`RecoveryRequired` otherwise) and are kept as they are.
/// Returns whether the file changed. Crash safety as for
/// [`seal_file_in_place`].
pub fn seal_lines_in_place(path: impl AsRef<Path>, key: &AtRestKey, purpose: &str) -> OicResult<bool> {
    let path = path.as_ref();
    let raw = std::fs::read(path).map_err(|e| file_error(path, e))?;
    let complete = raw.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
    let mut out = Vec::with_capacity(raw.len() * 2);
    let mut changed = complete < raw.len();
    for line in raw[..complete].split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        if is_sealed_line(line) {
            open_line(key, purpose, line)?;
            out.extend_from_slice(line);
        } else {
            out.extend_from_slice(&seal_line(key, purpose, line)?);
            changed = true;
        }
        out.push(b'\n');
    }
    if changed {
        replace_file(path, &out)?;
    } else {
        // As in [`seal_file_in_place`]: an unchanged rerun makes the earlier
        // rename durable before it reports success.
        sync_parent(path).map_err(|e| file_error(path, e))?;
    }
    Ok(changed)
}

fn file_error(path: &Path, error: std::io::Error) -> OicError {
    let code = if error.kind() == std::io::ErrorKind::NotFound { ErrorCode::NotFound } else { ErrorCode::AuthorityUnavailable };
    OicError::new(code, format!("{}: {}", path.display(), error.kind()))
}

fn replace_file(path: &Path, bytes: &[u8]) -> OicResult<()> {
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".sealing");
    let temporary = std::path::PathBuf::from(temporary);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(&temporary).map_err(|e| file_error(&temporary, e))?;
    std::io::Write::write_all(&mut file, bytes).and_then(|_| file.sync_all()).map_err(|e| file_error(&temporary, e))?;
    std::fs::rename(&temporary, path).map_err(|e| file_error(path, e))?;
    sync_parent(path).map_err(|e| file_error(path, e))
}

/// fsync the directory holding `path`, so its entry survives a power loss.
fn sync_parent(path: &Path) -> std::io::Result<()> {
    let directory = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    std::fs::File::open(directory).and_then(|d| d.sync_all())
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
    fn software_records_keep_the_v1_layout() {
        // A record laid out by hand as v1 wrote it: MAGIC || nonce || XChaCha20-Poly1305(purpose as AAD).
        let nonce = [9u8; NONCE_LEN];
        let ciphertext = XChaCha20Poly1305::new((&[5u8; 32]).into())
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: b"v1 record", aad: b"OIC/AT_REST/test/v1" })
            .unwrap();
        let record = [MAGIC.as_slice(), &nonce, &ciphertext].concat();
        assert_eq!(open(&AtRestKey::from_bytes([5; 32]), "OIC/AT_REST/test/v1", &record).unwrap(), b"v1 record");
    }

    #[test]
    fn protected_keys_seal_through_their_backend_and_never_open_the_other_kind() {
        let backend = AtRestKey::from_bytes([7; 32]);
        let protected = AtRestKey::protected(Arc::new(backend.clone()));
        assert!(protected.is_protected() && !backend.is_protected());
        assert_eq!(format!("{protected:?}"), "AtRestKey(protected: software:xchacha20poly1305)");
        let sealed = seal(&protected, "OIC/AT_REST/test/v1", b"grant").unwrap();
        assert!(sealed.starts_with(PROTECTED_MAGIC) && is_sealed(&sealed));
        assert_eq!(open(&protected, "OIC/AT_REST/test/v1", &sealed).unwrap(), b"grant");
        assert_eq!(open(&protected, "OIC/AT_REST/other/v1", &sealed).unwrap_err().code, ErrorCode::RecoveryRequired);
        // Same key bytes, other kind: refused both ways.
        assert_eq!(open(&backend, "OIC/AT_REST/test/v1", &sealed).unwrap_err().code, ErrorCode::RecoveryRequired);
        let software = seal(&backend, "OIC/AT_REST/test/v1", b"grant").unwrap();
        assert_eq!(open(&protected, "OIC/AT_REST/test/v1", &software).unwrap_err().code, ErrorCode::RecoveryRequired);
        let mut tampered = sealed.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert_eq!(open(&protected, "OIC/AT_REST/test/v1", &tampered).unwrap_err().code, ErrorCode::RecoveryRequired);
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
        // CodeRabbit review on PR #112: a crash mid-write leaves only the
        // staging file, never a short key at the path, and a retry creates
        // the key; no staging file remains after a create or a refusal.
        let retried = dir.path().join("retried.key");
        std::fs::write(dir.path().join("retried.key.creating-00"), [7; 5]).unwrap();
        assert!(!retried.exists());
        let key = AtRestKey::create(&retried).unwrap();
        assert_eq!(std::fs::metadata(&retried).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(open(&AtRestKey::load(&retried).unwrap(), "p", &seal(&key, "p", b"y").unwrap()).unwrap(), b"y");
        let staged: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".creating"))
            .collect();
        assert_eq!(staged, ["retried.key.creating-00"], "a create or a refusal leaves no staging file of its own");

        // CodeRabbit review on PR #112: concurrent creates of one path never
        // publish each other's bytes; exactly one wins, and its key is the
        // one on disk.
        for round in 0..20 {
            let path = dir.path().join(format!("race-{round}.key"));
            let results: Vec<OicResult<AtRestKey>> = std::thread::scope(|s| {
                let handles: Vec<_> = (0..8).map(|_| s.spawn(|| AtRestKey::create(&path))).collect();
                handles.into_iter().map(|h| h.join().unwrap()).collect()
            });
            let mut winners = results.iter().filter_map(|r| r.as_ref().ok());
            let winner = winners.next().expect("one create wins");
            assert!(winners.next().is_none(), "round {round}: two creates won");
            assert!(results.iter().filter_map(|r| r.as_ref().err()).all(|e| e.code == ErrorCode::Conflict));
            assert_eq!(open(&AtRestKey::load(&path).unwrap(), "p", &seal(winner, "p", b"z").unwrap()).unwrap(), b"z", "round {round}");
        }
    }

    #[test]
    fn backend_failures_keep_their_code() {
        struct Unavailable;
        impl KeyProtection for Unavailable {
            fn describe(&self) -> String {
                "test:unavailable".into()
            }
            fn seal(&self, _: &[u8], plaintext: &[u8]) -> OicResult<Vec<u8>> {
                Ok(plaintext.to_vec())
            }
            fn open(&self, _: &[u8], _: &[u8]) -> OicResult<Zeroizing<Vec<u8>>> {
                Err(OicError::new(ErrorCode::AuthorityUnavailable, "token removed"))
            }
        }
        let key = AtRestKey::protected(Arc::new(Unavailable));
        let sealed = seal(&key, "p", b"x").unwrap();
        assert_eq!(open(&key, "p", &sealed).unwrap_err().code, ErrorCode::AuthorityUnavailable);
    }

    #[test]
    fn sealed_lines_are_hex_and_refuse_plaintext() {
        let key = AtRestKey::from_bytes([3; 32]);
        let line = seal_line(&key, "p", b"{\"amount\":\"7\"}\n").unwrap();
        assert!(line.iter().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert!(is_sealed_line(&line) && !is_sealed_line(b"123456789012345678901234567890"));
        assert_eq!(open_line(&key, "p", &line).unwrap(), b"{\"amount\":\"7\"}\n");
        assert_eq!(open_line(&key, "p", b"{\"amount\":\"7\"}").unwrap_err().code, ErrorCode::RecoveryRequired);
        assert_eq!(open_line(&AtRestKey::from_bytes([4; 32]), "p", &line).unwrap_err().code, ErrorCode::RecoveryRequired);
    }

    #[test]
    fn in_place_sealing_is_atomic_idempotent_and_refuses_a_foreign_key() {
        let dir = tempfile::tempdir().unwrap();
        let key = AtRestKey::from_bytes([3; 32]);
        let file = dir.path().join("state.json");
        std::fs::write(&file, b"{\"counterparty\":\"acme\"}").unwrap();
        assert!(seal_file_in_place(&file, &key, "f").unwrap());
        let sealed = std::fs::read(&file).unwrap();
        assert!(!sealed.windows(4).any(|w| w == b"acme"));
        assert_eq!(open(&key, "f", &sealed).unwrap(), b"{\"counterparty\":\"acme\"}");
        assert!(!seal_file_in_place(&file, &key, "f").unwrap(), "a second run changes nothing");
        assert_eq!(std::fs::read(&file).unwrap(), sealed);
        assert_eq!(seal_file_in_place(&file, &AtRestKey::from_bytes([4; 32]), "f").unwrap_err().code, ErrorCode::RecoveryRequired);
        assert!(!dir.path().join("state.json.sealing").exists());
        assert_eq!(seal_file_in_place(dir.path().join("missing"), &key, "f").unwrap_err().code, ErrorCode::NotFound);

        // A journal: one already-sealed line, two plaintext lines, a torn tail.
        let journal = dir.path().join("log.jsonl");
        let first = seal_line(&key, "j", b"{\"n\":1}").unwrap();
        std::fs::write(&journal, [first.as_slice(), b"\n{\"n\":2,\"to\":\"acme\"}\n{\"n\":3}\n{\"n\":4"].concat()).unwrap();
        assert!(seal_lines_in_place(&journal, &key, "j").unwrap());
        let text = std::fs::read(&journal).unwrap();
        assert!(!text.windows(4).any(|w| w == b"acme"));
        let lines: Vec<_> = text.split(|b| *b == b'\n').filter(|l| !l.is_empty()).map(|l| open_line(&key, "j", l).unwrap()).collect();
        assert_eq!(lines, vec![b"{\"n\":1}".to_vec(), b"{\"n\":2,\"to\":\"acme\"}".to_vec(), b"{\"n\":3}".to_vec()], "torn tail dropped, order kept");
        assert!(text.starts_with(&first), "a sealed line is kept as written");
        assert!(!seal_lines_in_place(&journal, &key, "j").unwrap());
        assert_eq!(seal_lines_in_place(&journal, &AtRestKey::from_bytes([4; 32]), "j").unwrap_err().code, ErrorCode::RecoveryRequired);
    }
}
