//! Trust roots of the approval client, configured out of band (never from
//! the console) and the adapters pinned into this build.
//!
//! The file is JSON:
//!
//! ```text
//! {
//!   "schema_version": 1,
//!   "admin_keys": [{ "credential_id": "admin-1", "public_key_hex": "<32-byte ed25519 hex>" }, ...],
//!   "admin_quorum": 2,
//!   "chain_profiles": [ChainProfile, ...],
//!   "accepted_verifier_builds": { "<adapter_id>": ["<verifier build hash hex>", ...] }
//! }
//! ```
//!
//! `init-trust` fills `accepted_verifier_builds` from the adapters compiled
//! into the producing binary, so a trust file pins that build: a client
//! whose pinned adapter for an enrolled profile has a build hash not listed
//! refuses to verify anything ([`TrustRoots::verifier`]).
//!
//! How to use it: write the file once with `oic-approve init-trust` (or
//! [`TrustRoots::new`] then [`TrustRoots::save`]), distribute it to approvers
//! out of band, and open it with [`TrustRoots::load`]. Every command then
//! calls [`TrustRoots::verifier`] to get the pinned
//! [`IndependentVerifier`]. Invalid contents are refused with an
//! [`OicError`]; `init-trust` reports them as usage errors (exit 2) and the
//! other commands as refusals (exit 3).
//!
//! `init_trust_pins_this_build_and_foreign_builds_are_refused` in
//! `tests/approval_client.rs` shows the round trip, the no-overwrite rule,
//! and the refusal of a trust file pinning another verifier build.

use crate::{ClientError, ClientResult};
use ed25519_dalek::VerifyingKey;
use oic_adapter_api::{ChainAdapter, ChainProfile};
use oic_approval_verifier::IndependentVerifier;
use oic_domain_types::*;
use oic_policy_kernel::{AdminKey, ApproverKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

/// Current trust-file schema version. [`TrustRoots::validate`] refuses any
/// other value.
pub const TRUST_SCHEMA_VERSION: u16 = 1;

/// One enrolled administrative credential, as written in `admin_keys`.
/// Administrators sign policies and registry destinations; the verifier
/// counts their signatures against [`TrustRoots::admin_quorum`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminKeyEntry {
    /// The administrator's credential id, as it appears on signatures.
    pub credential_id: CredentialId,
    /// Lowercase hex of the public key: 32-byte Ed25519, or the 33-byte
    /// compressed key of `passkey`.
    pub public_key_hex: String,
    /// The administrator's own passkey or security key, when they hold one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkey: Option<ApproverKey>,
}

impl AdminKeyEntry {
    fn new(credential_id: CredentialId, key: AdminKey) -> Self {
        let public_key_hex = key.public_key_hex();
        let passkey = match key {
            AdminKey::Ed25519(_) => None,
            AdminKey::Passkey(key) => Some(key),
        };
        AdminKeyEntry { credential_id, public_key_hex, passkey }
    }

    fn key(&self) -> OicResult<AdminKey> {
        let Some(passkey) = &self.passkey else { return parse_verifying_key(&self.public_key_hex).map(AdminKey::from) };
        let key = AdminKey::Passkey(passkey.clone());
        key.validate()?;
        if key.public_key_hex() != self.public_key_hex {
            return Err(OicError::invalid_request("public_key_hex is not the passkey's key"));
        }
        Ok(key)
    }
}

/// Contents of `trust.json`; see the module docs for the file format.
///
/// How to use it: build one with [`TrustRoots::new`] or open one with
/// [`TrustRoots::load`], then call [`TrustRoots::verifier`]. Fields are
/// public so tests and tools can construct or inspect a file, but a value
/// built by hand is only trusted after [`TrustRoots::validate`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustRoots {
    /// Must equal [`TRUST_SCHEMA_VERSION`].
    pub schema_version: u16,
    /// The administrative roster; credential ids and keys must be distinct.
    pub admin_keys: Vec<AdminKeyEntry>,
    /// How many distinct administrators must sign a policy or destination;
    /// between 1 and the number of `admin_keys`.
    pub admin_quorum: u8,
    /// The enrolled chain profiles; ids must be distinct and each profile's
    /// adapter must be pinned in this build ([`pinned_adapters`]).
    pub chain_profiles: Vec<ChainProfile>,
    /// Adapter id -> verifier build hashes this client accepts.
    pub accepted_verifier_builds: BTreeMap<AdapterId, Vec<Hash32>>,
}

/// The chain adapters compiled into this binary, keyed by adapter id: EVM,
/// Solana, Bitcoin and XRPL. A profile for any other adapter is refused by
/// [`TrustRoots::validate`] with `UnsupportedCapability`. Callers normally
/// go through [`TrustRoots::accepted_adapter`], which also checks the
/// pinned build.
pub fn pinned_adapters() -> BTreeMap<AdapterId, Arc<dyn ChainAdapter>> {
    let mut adapters: BTreeMap<AdapterId, Arc<dyn ChainAdapter>> = BTreeMap::new();
    adapters.insert(AdapterId::unchecked(oic_adapter_evm::ADAPTER_ID), Arc::new(oic_adapter_evm::EvmAdapter::new()));
    adapters.insert(AdapterId::unchecked(oic_adapter_solana::ADAPTER_ID), Arc::new(oic_adapter_solana::SolanaAdapter::new()));
    adapters.insert(AdapterId::unchecked(oic_adapter_bitcoin::ADAPTER_ID), Arc::new(oic_adapter_bitcoin::BitcoinAdapter::new()));
    adapters.insert(AdapterId::unchecked(oic_adapter_xrpl::ADAPTER_ID), Arc::new(oic_adapter_xrpl::XrplAdapter::new()));
    adapters
}

/// Verifier build hashes of the adapters compiled into this binary.
/// [`TrustRoots::new`] writes these into `accepted_verifier_builds`, which is
/// how a trust file pins the build that produced it.
pub fn compiled_verifier_builds() -> BTreeMap<AdapterId, Vec<Hash32>> {
    let mut builds = BTreeMap::new();
    builds.insert(AdapterId::unchecked(oic_adapter_evm::ADAPTER_ID), vec![oic_adapter_evm::verifier_build_hash()]);
    builds.insert(AdapterId::unchecked(oic_adapter_solana::ADAPTER_ID), vec![oic_adapter_solana::verifier_build_hash()]);
    builds.insert(AdapterId::unchecked(oic_adapter_bitcoin::ADAPTER_ID), vec![oic_adapter_bitcoin::verifier_build_hash()]);
    builds.insert(AdapterId::unchecked(oic_adapter_xrpl::ADAPTER_ID), vec![oic_adapter_xrpl::verifier_build_hash()]);
    builds
}

/// Decode a 32-byte Ed25519 public key from hex. Surrounding whitespace and
/// a `0x` prefix are accepted. Non-hex input, a length other than 32 bytes,
/// or bytes that are not a valid curve point are refused with
/// `InvalidRequest`.
pub fn parse_verifying_key(hex_str: &str) -> OicResult<VerifyingKey> {
    let bytes = hex::decode(hex_str.trim().trim_start_matches("0x")).map_err(|_| OicError::invalid_request("public key is not hex"))?;
    let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| OicError::invalid_request("ed25519 public key must be 32 bytes"))?;
    VerifyingKey::from_bytes(&arr).map_err(|_| OicError::invalid_request("not a valid ed25519 public key"))
}

/// Parse a validated credential identifier from a command-line value. An
/// identifier that [`CredentialId::new`] rejects is a
/// [`ClientError::Usage`] (exit 2) whose message shows the sanitized input.
pub fn parse_credential_id(s: &str) -> ClientResult<CredentialId> {
    CredentialId::new(s).ok_or_else(|| ClientError::Usage(format!("invalid credential id `{}`", oic_approval_verifier::sanitize_display_text(s))))
}

/// Parse one `--admin-key` value, `<credential_id>=<ed25519 public key hex>`.
/// A missing `=`, a bad credential id, or a bad key is a
/// [`ClientError::Usage`] (exit 2).
pub fn parse_admin_key_arg(arg: &str) -> ClientResult<(CredentialId, VerifyingKey)> {
    let (id, key) = arg.split_once('=').ok_or_else(|| ClientError::Usage("--admin-key must be <credential_id>=<ed25519 pubkey hex>".into()))?;
    let id = parse_credential_id(id)?;
    let key = parse_verifying_key(key).map_err(|e| ClientError::Usage(format!("--admin-key {id}: {}", e.detail)))?;
    Ok((id, key))
}

impl TrustRoots {
    /// Build trust roots pinning this binary's adapter builds
    /// ([`compiled_verifier_builds`]) and check them with
    /// [`TrustRoots::validate`], whose errors it returns unchanged.
    pub fn new(admin_keys: Vec<(CredentialId, AdminKey)>, admin_quorum: u8, chain_profiles: Vec<ChainProfile>) -> OicResult<TrustRoots> {
        let t = TrustRoots {
            schema_version: TRUST_SCHEMA_VERSION,
            admin_keys: admin_keys.into_iter().map(|(id, k)| AdminKeyEntry::new(id, k)).collect(),
            admin_quorum,
            chain_profiles,
            accepted_verifier_builds: compiled_verifier_builds(),
        };
        t.validate()?;
        Ok(t)
    }

    /// Structural checks: schema version, a satisfiable non-zero quorum over
    /// distinct, well-formed admin keys, distinct chain profiles, and a
    /// pinned adapter for every profile.
    ///
    /// Each failure is an `InvalidRequest` [`OicError`], except a profile
    /// whose adapter this build does not pin, which is
    /// `UnsupportedCapability`. Build hashes are not checked here; see
    /// [`TrustRoots::verifier`].
    pub fn validate(&self) -> OicResult<()> {
        if self.schema_version != TRUST_SCHEMA_VERSION {
            return Err(OicError::invalid_request(format!("unsupported trust schema version {}", self.schema_version)));
        }
        let keys = self.admin_verifying_keys()?;
        if self.admin_quorum == 0 {
            return Err(OicError::invalid_request("administrative quorum must be at least 1"));
        }
        if usize::from(self.admin_quorum) > keys.len() {
            return Err(OicError::invalid_request(format!("administrative quorum {} exceeds the {} enrolled admin keys", self.admin_quorum, keys.len())));
        }
        let ids: BTreeSet<&CredentialId> = keys.iter().map(|(c, _)| c).collect();
        let pks: BTreeSet<String> = keys.iter().map(|(_, k)| k.public_key_hex()).collect();
        if ids.len() != keys.len() || pks.len() != keys.len() {
            return Err(OicError::invalid_request("admin credentials and keys must be distinct"));
        }
        if self.chain_profiles.is_empty() {
            return Err(OicError::invalid_request("at least one chain profile must be enrolled"));
        }
        let pids: BTreeSet<&ChainProfileId> = self.chain_profiles.iter().map(|p| &p.chain_profile_id).collect();
        if pids.len() != self.chain_profiles.len() {
            return Err(OicError::invalid_request("chain profile ids must be distinct"));
        }
        let adapters = pinned_adapters();
        for p in &self.chain_profiles {
            if !adapters.contains_key(&p.adapter_id) {
                return Err(OicError::unsupported(format!("chain profile {} needs adapter `{}`, which this client does not pin", p.chain_profile_id, p.adapter_id)));
            }
        }
        Ok(())
    }

    /// Decoded administrative roster, in file order. A malformed key is
    /// refused with `InvalidRequest` naming its credential id.
    pub fn admin_verifying_keys(&self) -> OicResult<Vec<(CredentialId, AdminKey)>> {
        self.admin_keys
            .iter()
            .map(|e| {
                let k = e.key().map_err(|err| OicError::invalid_request(format!("admin key {}: {}", e.credential_id, err.detail)))?;
                Ok((e.credential_id.clone(), k))
            })
            .collect()
    }

    /// The enrolled profile with `id`; a profile that is not enrolled is
    /// refused with a scope error.
    pub fn profile(&self, id: &ChainProfileId) -> OicResult<&ChainProfile> {
        self.chain_profiles
            .iter()
            .find(|p| &p.chain_profile_id == id)
            .ok_or_else(|| OicError::scope(format!("chain profile {id} is not enrolled in the trust roots")))
    }

    /// The pinned adapter for `adapter_id`, provided the trust roots accept
    /// its verifier build. An adapter this build does not pin, or whose
    /// build hash is not in `accepted_verifier_builds`, is refused with
    /// `UnsupportedCapability`.
    pub fn accepted_adapter(&self, adapter_id: &AdapterId) -> OicResult<Arc<dyn ChainAdapter>> {
        let adapter = pinned_adapters()
            .remove(adapter_id)
            .ok_or_else(|| OicError::unsupported(format!("no pinned adapter `{adapter_id}` in this client")))?;
        let build = adapter.manifest().verifier_build_hash;
        let accepted = self.accepted_verifier_builds.get(adapter_id).is_some_and(|v| v.contains(&build));
        if !accepted {
            return Err(OicError::unsupported(format!("this client's `{adapter_id}` verifier build {build} is not accepted by the trust roots")));
        }
        Ok(adapter)
    }

    /// The [`IndependentVerifier`] for these roots: every enrolled profile's
    /// pinned adapter must have an accepted build, otherwise the whole
    /// client refuses (a trust file pins the build that produced it).
    ///
    /// Every command calls this before it renders anything, so a trust file
    /// from a different build makes `show` exit 3 with
    /// `UnsupportedCapability`
    /// (`init_trust_pins_this_build_and_foreign_builds_are_refused`).
    pub fn verifier(&self) -> OicResult<IndependentVerifier> {
        self.validate()?;
        let mut adapters = BTreeMap::new();
        for p in &self.chain_profiles {
            adapters.insert(p.adapter_id.clone(), self.accepted_adapter(&p.adapter_id)?);
        }
        Ok(IndependentVerifier::new(adapters, self.chain_profiles.clone(), self.admin_verifying_keys()?, self.admin_quorum))
    }

    /// Load and validate a trust file. Parse failures are I/O errors
    /// (exit 5); invalid contents are refusals (exit 3).
    pub fn load(path: &Path) -> ClientResult<TrustRoots> {
        let t: TrustRoots = crate::read_json(path)?;
        t.validate()?;
        Ok(t)
    }

    /// Parse and validate trust roots from JSON bytes, such as the file the
    /// browser approver loads from its own origin. Same checks as
    /// [`TrustRoots::load`].
    pub fn parse(bytes: &[u8]) -> ClientResult<TrustRoots> {
        let t: TrustRoots = serde_json::from_slice(bytes).map_err(|e| ClientError::Io(format!("cannot parse trust roots: {e}")))?;
        t.validate()?;
        Ok(t)
    }

    /// Write a new trust file with mode `0644`. An existing file is never
    /// overwritten: that is a [`ClientError::Io`] (exit 5).
    pub fn save(&self, path: &Path) -> ClientResult<()> {
        crate::write_new_json(path, self, 0o644)
    }
}
