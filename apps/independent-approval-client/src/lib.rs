//! # oic-approval-client
//!
//! The independently distributed approval client of RFC 0001 §4.3 and
//! RFC 0002 §8 (threat tests A34/C15). It never trusts text supplied by the
//! management console: every value it shows or signs is recomputed from the
//! signed objects of an [`ApprovalPackage`](oic_domain_types::ApprovalPackage)
//! by the chain adapters compiled into this binary, whose verifier build
//! hashes the operator pins in the trust file.
//!
//! * [`trust`]: the trust-roots file (administrative roster and quorum,
//!   enrolled chain profiles, accepted verifier builds) and the pinned
//!   adapters.
//! * [`keyfile`]: approver credentials encrypted at rest
//!   (PBKDF2-HMAC-SHA256 + ChaCha20-Poly1305).
//! * [`commands`]: one function per `oic-approve` subcommand. The binary is
//!   a thin clap layer over these functions.
//!
//! Every command returns a [`ClientError`] whose [`exit_code`](ClientError::exit_code)
//! is the process exit status: `0` ok, `2` usage, `3` verification refused,
//! `4` destination mismatch, `5` I/O.
//!
//! # How to use it
//!
//! From a shell, build the `oic-approve` binary
//! (`cargo run -p oic-approval-client --bin oic-approve -- --help`) and run
//! the subcommands in this order:
//!
//! 1. `init-trust --out trust.json --admin-key <id>=<hex> ... --admin-quorum N
//!    --profile profile.json ...` writes the trust roots, out of band from the
//!    console ([`commands::init_trust`]).
//! 2. `keygen --out key.json --credential-id ... --role treasury_approver
//!    --passphrase-env VAR` writes an encrypted approver key and prints the
//!    `--approver` value an administrator enrolls ([`commands::keygen`]).
//! 3. `show --trust trust.json --package package.json` prints the approval
//!    card recomputed from the package bytes ([`commands::show`]).
//! 4. `approve ... --grant-id ... --ttl-seconds ... --out grant.json` shows
//!    the same card, asks for `y`, and writes the signed grant
//!    ([`commands::approve`]).
//! 5. `verify-grant` and `inspect-envelope` audit a grant or an authorization
//!    envelope against the same package ([`commands::verify_grant`],
//!    [`commands::inspect_envelope`]).
//!
//! From Rust, call the same functions in [`commands`] with an `out` writer
//! and match on [`ClientError`]. Every function reads its inputs from files,
//! never from the console, and refuses (exit `3`) rather than shows a value
//! it could not recompute.
//!
//! # Tests that show it
//!
//! `tests/approval_client.rs` drives every command as a library call and the
//! built binary: `binary_keygen_approve_verify_and_inspect_end_to_end` is the
//! whole flow, and `a34_c15_bytes_paying_another_address_exit_4_and_no_grant`
//! is the substituted-address refusal.

pub mod commands;
pub mod keyfile;
pub mod trust;

use oic_domain_types::{ErrorCode, OicError};
use std::fmt;
use std::io::Write;
use std::path::Path;

/// Exit status `0`: the command finished and every check passed.
pub const EXIT_OK: i32 = 0;
/// Exit status `2`: a malformed command line or argument value
/// ([`ClientError::Usage`]). Clap's own usage errors also exit `2`.
pub const EXIT_USAGE: i32 = 2;
/// Exit status `3`: a signature, scope, hash, freshness, or confirmation
/// check refused ([`ClientError::Refused`]). Nothing was signed or written.
pub const EXIT_REFUSED: i32 = 3;
/// Exit status `4`: the candidate bytes pay an address other than the
/// registry destination ([`ClientError::DestinationMismatch`]). Do not
/// approve; `a34_c15_bytes_paying_another_address_exit_4_and_no_grant` in
/// `tests/approval_client.rs` shows it.
pub const EXIT_DESTINATION_MISMATCH: i32 = 4;
/// Exit status `5`: a file could not be read, parsed, or written
/// ([`ClientError::Io`]), including a refusal to overwrite an existing file.
pub const EXIT_IO: i32 = 5;

/// Typed failure of a client command; each variant maps to one exit code.
///
/// How to use it: every function in [`commands`] returns
/// [`ClientResult`]. Call [`exit_code`](ClientError::exit_code) for the
/// process status and [`code`](ClientError::code) for the stable verifier
/// [`ErrorCode`] of a refusal. A verifier [`OicError`] converts into
/// [`ClientError::Refused`] with `?`. `binary_show_exit_codes_and_card` in
/// `tests/approval_client.rs` checks the exit code of each variant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientError {
    /// Bad argument value (exit 2).
    Usage(String),
    /// Verification refused (exit 3). Carries the stable verifier error.
    Refused(OicError),
    /// Decoded recipient differs from the registry destination (exit 4).
    DestinationMismatch(String),
    /// Reading, parsing, or writing a file failed (exit 5).
    Io(String),
}

impl ClientError {
    /// The process exit status for this error: [`EXIT_USAGE`],
    /// [`EXIT_REFUSED`], [`EXIT_DESTINATION_MISMATCH`], or [`EXIT_IO`].
    /// `oic-approve` passes it to `std::process::exit`.
    pub fn exit_code(&self) -> i32 {
        match self {
            ClientError::Usage(_) => EXIT_USAGE,
            ClientError::Refused(_) => EXIT_REFUSED,
            ClientError::DestinationMismatch(_) => EXIT_DESTINATION_MISMATCH,
            ClientError::Io(_) => EXIT_IO,
        }
    }

    /// The stable verifier error code of a [`ClientError::Refused`], such as
    /// `ErrorCode::StaleEvidence`; `None` for the other variants. Tests
    /// assert on this code rather than on message text.
    pub fn code(&self) -> Option<ErrorCode> {
        match self {
            ClientError::Refused(e) => Some(e.code),
            _ => None,
        }
    }
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientError::Usage(d) => write!(f, "usage: {d}"),
            ClientError::Refused(e) => write!(f, "refused: {e}"),
            ClientError::DestinationMismatch(d) => write!(f, "destination mismatch: {d}"),
            ClientError::Io(d) => write!(f, "i/o: {d}"),
        }
    }
}

impl std::error::Error for ClientError {}

impl From<OicError> for ClientError {
    fn from(e: OicError) -> Self {
        ClientError::Refused(e)
    }
}

/// The result every client command and file helper returns; see
/// [`ClientError`] for the exit code of each failure.
pub type ClientResult<T> = Result<T, ClientError>;

pub(crate) fn io_err(path: &Path, what: &str, e: impl fmt::Display) -> ClientError {
    ClientError::Io(format!("{what} {}: {e}", path.display()))
}

pub(crate) fn out_err(e: std::io::Error) -> ClientError {
    ClientError::Io(format!("writing output: {e}"))
}

/// Read and parse a JSON file into `T`, such as an
/// [`ApprovalPackage`](oic_domain_types::ApprovalPackage) or an
/// [`ApprovalGrant`](oic_domain_types::ApprovalGrant).
///
/// A missing, unreadable, or malformed file is [`ClientError::Io`] (exit
/// `5`); the message names the path. The parsed value is not validated:
/// callers such as [`trust::TrustRoots::load`] and
/// [`commands::load_package`] check it.
pub fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> ClientResult<T> {
    let bytes = std::fs::read(path).map_err(|e| io_err(path, "cannot read", e))?;
    serde_json::from_slice(&bytes).map_err(|e| io_err(path, "cannot parse", e))
}

/// Create `path` (which must not exist) with `bytes`. On Unix the file is
/// created with `mode` from the start, so secrets are never world-readable,
/// even briefly. A partially written file is removed.
///
/// How to call it: pass `0o600` for secrets (key files) and `0o644` for
/// public outputs (trust roots, grants). An existing `path` is refused with
/// [`ClientError::Io`] rather than overwritten; a write or `fsync` failure
/// is also [`ClientError::Io`]. On non-Unix targets `mode` is ignored.
/// `keygen_writes_encrypted_0600_key_that_only_the_passphrase_opens` in
/// `tests/approval_client.rs` checks the `0600` mode.
pub fn write_new_file(path: &Path, bytes: &[u8], mode: u32) -> ClientResult<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut f = opts.open(path).map_err(|e| io_err(path, "cannot create (refusing to overwrite an existing file)", e))?;
    let written = f.write_all(bytes).and_then(|_| f.sync_all());
    if let Err(e) = written {
        drop(f);
        let _ = std::fs::remove_file(path);
        return Err(io_err(path, "cannot write", e));
    }
    Ok(())
}

/// Serialize `value` as pretty JSON, with a trailing newline, into a new
/// file created by [`write_new_file`] with `mode`. Serialization and write
/// failures, and an existing `path`, are [`ClientError::Io`].
pub fn write_new_json<T: serde::Serialize>(path: &Path, value: &T, mode: u32) -> ClientResult<()> {
    let mut bytes = serde_json::to_vec_pretty(value).map_err(|e| ClientError::Io(format!("cannot serialize {}: {e}", path.display())))?;
    bytes.push(b'\n');
    write_new_file(path, &bytes, mode)
}
