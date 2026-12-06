//! File formats of one provisioned node directory.
//!
//! Public configuration is JSON; roster-derived and secret material is the
//! workspace's canonical encoding. Secrets are mode 0600 under a 0700
//! directory, and reads refuse group/other access the same way the signer
//! core process does.

use oic_domain_types::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;

/// The role a node directory was provisioned for; `run` starts that role.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Holds a key share; spawns the signer-core child process.
    Signer,
    /// Runs the coordinator, broadcaster and intake; reaches the authority
    /// over channel 12.
    Gateway,
    /// The D1 authorization-state authority.
    Authority,
    /// Retains authority checkpoints and journal floors.
    Witness,
}

impl Role {
    /// The roster role this node is admitted under.
    pub fn membership_role(self) -> oic_membership::Role {
        match self {
            Role::Signer => oic_membership::Role::Signer,
            Role::Gateway => oic_membership::Role::Gateway,
            Role::Authority => oic_membership::Role::Authority,
            Role::Witness => oic_membership::Role::Witness,
        }
    }
}

/// `node.json`: the public description of one node directory.
#[derive(Serialize, Deserialize)]
///
/// Read it with [`read_config`], which refuses a group/other-readable file
/// and a configuration that is not `development_only`.
pub struct NodeConfig {
    /// The role this directory runs.
    pub role: Role,
    /// Node index in the reference topology (see [`role_of`]).
    pub index: usize,
    /// When `provision` wrote the directory.
    pub provisioned_at: UnixSeconds,
    /// Always true for directories this runner provisions. `run` refuses a
    /// configuration that claims otherwise, so nobody promotes these files
    /// to production by renaming a directory.
    pub development_only: bool,
    /// Signers only: the file holding the external high-water mark of this
    /// signer's one-time-state ledger (RFC 0001 §6.3). `corerun` opens the
    /// ledger with `FileLedger::open_fenced` over it and refuses to start
    /// without it. `provision` puts it under `<out>/ledger-witness/`,
    /// outside every node directory, so restoring a node directory from a
    /// snapshot cannot roll the mark back with it; a deployment points it
    /// at storage on another volume or host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger_witness: Option<std::path::PathBuf>,
}

/// Trust roots as provisioned bytes; Ed25519 credentials only.
#[derive(Serialize, Deserialize)]
///
/// Convert with [`ProvisionedRoots::into_roots`] before opening a signer.
pub struct ProvisionedRoots {
    /// The authority's Ed25519 receipt-verification key.
    pub authority_key: [u8; 32],
    /// Administrator credentials and their Ed25519 keys.
    pub admins: Vec<(CredentialId, [u8; 32])>,
    /// Administrator signatures required for an administrative act.
    pub quorum: u8,
    /// Accepted verifier build hashes per adapter.
    pub builds: BTreeMap<AdapterId, Vec<Hash32>>,
    /// Verified against the provisioned admins and signer identity by `Signer::open`.
    pub material_enrollment: MaterialEnrollment,
    /// Maximum tolerated clock skew, in seconds.
    pub skew: u64,
}

impl ProvisionedRoots {
    /// The signer's `TrustRoots`. Refuses with `InvalidRequest` when a
    /// provisioned key is not a valid Ed25519 point. Approvers and chain
    /// profiles start empty.
    pub fn into_roots(self) -> OicResult<oic_signer::TrustRoots> {
        let key = |bytes: &[u8; 32]| {
            ed25519_dalek::VerifyingKey::from_bytes(bytes).map_err(|_| OicError::invalid_request("provisioned key is not a valid Ed25519 point"))
        };
        Ok(oic_signer::TrustRoots {
            authority_key_id: authority_key_id(),
            authority_pubkey: key(&self.authority_key)?,
            admin_keys: self.admins.iter().map(|(id, k)| Ok((id.clone(), key(k)?))).collect::<OicResult<Vec<_>>>()?,
            admin_quorum: self.quorum,
            approvers: Vec::new(),
            accepted_verifier_builds: self.builds,
            chain_profiles: Vec::new(),
            enrolled_materials: Some(self.material_enrollment),
            max_clock_skew_seconds: self.skew,
        })
    }
}

/// Institution id every development topology uses.
pub fn institution() -> InstitutionId {
    InstitutionId::unchecked("dev-institution")
}

/// Environment id every development topology uses.
pub fn environment() -> EnvironmentId {
    EnvironmentId::unchecked("dev-local")
}

/// Id of the chain key the `ceremony` command generates.
pub fn key_id() -> KeyId {
    KeyId::unchecked("dev-chain-key")
}

/// Id of the authority's receipt-signing key.
pub fn authority_key_id() -> KeyId {
    KeyId::unchecked("dev-authority-key")
}

/// Roster node id of node `index` (`node-<index>`).
pub fn node_id(index: usize) -> NodeId {
    NodeId::unchecked(format!("node-{index}"))
}

/// Signing participant id of signer `index` (`participant-<index>`).
pub fn participant(index: usize) -> ParticipantId {
    ParticipantId::unchecked(format!("participant-{index}"))
}

/// The fixed role layout: nodes 0 to 2 are signers, 3 the gateway, 4 the
/// authority and 5 or above the witness.
pub fn role_of(index: usize) -> Role {
    match index {
        0..=2 => Role::Signer,
        3 => Role::Gateway,
        4 => Role::Authority,
        _ => Role::Witness,
    }
}

fn io(what: &str) -> impl Fn(std::io::Error) -> OicError + '_ {
    move |e| OicError::internal(format!("{what}: {e}"))
}

/// Create `dir` with mode 0700. Fails if it already exists.
pub fn private_dir(dir: &Path) -> OicResult<()> {
    fs::create_dir(dir).map_err(io("creating a node directory"))?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(io("restricting a node directory"))
}

/// Create `path` with mode 0600, write `bytes` and fsync. Refuses to
/// overwrite an existing file; use [`replace_canonical`] for staged updates.
pub fn write_secret(path: &Path, bytes: &[u8]) -> OicResult<()> {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .map_err(io("creating a secret file"))?;
    file.write_all(bytes).map_err(io("writing a secret file"))?;
    file.sync_all().map_err(io("syncing a secret file"))
}

/// [`write_secret`] of `value` in the canonical encoding.
pub fn write_canonical<T: Serialize>(path: &Path, value: &T) -> OicResult<()> {
    write_secret(path, &oic_canonical_encoding::canonical_bytes(value)?)
}

/// Atomically replace a staged artifact, such as a roster update: write a
/// sibling temp file with the same 0600 discipline, then rename it over the
/// destination. `write_secret` stays refuse-to-overwrite for real secrets.
pub fn replace_canonical<T: Serialize>(path: &Path, value: &T) -> OicResult<()> {
    let staged = path.with_extension("staged");
    let _ = fs::remove_file(&staged);
    write_secret(&staged, &oic_canonical_encoding::canonical_bytes(value)?)?;
    fs::rename(&staged, path).map_err(io("staging a replacement file"))
}

/// [`write_secret`] of `value` as pretty JSON (used for `node.json`).
pub fn write_json<T: Serialize>(path: &Path, value: &T) -> OicResult<()> {
    let json = serde_json::to_vec_pretty(value).map_err(|e| OicError::internal(format!("encoding node.json: {e}")))?;
    write_secret(path, &json)
}

/// Read a file after checking the directory and file deny group/other access.
pub fn read_private(dir: &Path, name: &str) -> OicResult<Vec<u8>> {
    for target in [dir.to_path_buf(), dir.join(name)] {
        let mode = fs::metadata(&target).map_err(io("reading provisioned metadata"))?.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(OicError::invalid_request(format!("{} is group/other accessible (mode {:o}); refuse to use it", target.display(), mode)));
        }
    }
    fs::read(dir.join(name)).map_err(io("reading a provisioned file"))
}

/// [`read_private`] of `dir/name`, decoded from the canonical encoding.
pub fn read_canonical<T: serde::de::DeserializeOwned>(dir: &Path, name: &str) -> OicResult<T> {
    oic_canonical_encoding::from_canonical_bytes(&read_private(dir, name)?)
}

/// [`read_private`] of a raw 32-byte key; `InvalidRequest` for any other
/// length.
pub fn read_key32(dir: &Path, name: &str) -> OicResult<[u8; 32]> {
    read_private(dir, name)?
        .try_into()
        .map_err(|_| OicError::invalid_request(format!("{name} must be exactly 32 bytes")))
}

/// Read `dir/node.json`. Refuses with `InvalidRequest` when it does not
/// parse or is not `development_only`, and like [`read_private`] when the
/// directory or file is group/other accessible.
pub fn read_config(dir: &Path) -> OicResult<NodeConfig> {
    let bytes = read_private(dir, "node.json")?;
    let config: NodeConfig = serde_json::from_slice(&bytes).map_err(|e| OicError::invalid_request(format!("node.json: {e}")))?;
    if !config.development_only {
        return Err(OicError::invalid_request("this runner only runs development_only directories (RFC 0002 §9: production provisioning is per security domain)"));
    }
    Ok(config)
}
