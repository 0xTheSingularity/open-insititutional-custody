//! # oic-service-local-stack
//!
//! Development-only D1 custody composition. Not a production deployment profile.
//! Not audited; never use it with real funds.
//!
//! One process runs the API, one D1 authority, the coordinator with
//! co-resident signers (EVM cggmp24 2-of-3, Bitcoin 1-of-1 development key,
//! Solana and XRPL FROST 2-of-3), the broadcaster, the reconciler and durable
//! EVM, Solana, Bitcoin and XRPL simulators, all on local files under one
//! state directory.
//!
//! How to use it (the `oic-local-stack` binary wraps these calls):
//!
//! 1. [`bootstrap`] once with a state directory, a handoff directory outside
//!    it, and the independent approver's Ed25519 public key.
//! 2. [`Stack::open`] the state directory (it takes an exclusive lock and
//!    recovers in-flight work), then serve [`Stack::router`]: the
//!    `oic-service-api` routes plus `/local/v1/*` (catalog, intents, status,
//!    simulator controls, vault creation, configuration approval,
//!    freeze/unfreeze and halt).
//! 3. Drive the simulators with a [`Control`] posted to
//!    `/local/v1/controls` using the separate operator bearer from the
//!    handoff.
//!
//! `tests/money_loop.rs` runs the whole loop, including process death,
//! lost submission acknowledgements, ambiguous releases, journal tampering
//! and governance flows.

pub mod approver;
mod chain;
mod commonware;
mod admin_people;
mod dev_admin;
mod http;
mod provision;
mod signers;
mod storage;
pub mod live;
pub mod network;
pub mod testnet;
mod users;
pub use chain::{Action, Chain, Control, Outcome};
pub use provision::{bootstrap, bootstrap_live, NetworkKind};

use ed25519_dalek::SigningKey;
use fs2::FileExt;
use oic_authorization_state::{
    Authority, AuthorityConfig, AuthorityStore, Clock, FileAuthorityStore, SystemClock,
};
use oic_crypto_provider::{CryptoProvider, PeerMessage, ProtocolStep};
use oic_crypto_provider_dev::DevSingleKeyProvider;
use oic_crypto_provider_frost_ed25519::FrostEd25519Provider;
use oic_crypto_provider_cggmp24_secp256k1::Cggmp24Secp256k1Provider;
use oic_domain_types::*;
use oic_one_time_state_ledger::{ExternalHighWater, FileLedger};
use oic_service_api::{Api, ApiCredential, ApiStore, Catalog, Scope};
use oic_service_broadcaster::{Broadcaster, FileSubmissionStore};
use oic_service_chain_rpc::tokens::TokenDirectory;
use oic_service_coordinator::{Coordinator, FileOperationStore, InProcessSigner, SignerEndpoint};
use oic_service_reconciler::*;
use oic_signer::{FileGenerationStore, Signer, SignerIdentity, SigningMaterials, TrustRoots};
use provision::*;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};
use storage::*;

/// The signer trust configuration the signers put in force, once a signer
/// trust proposal changed it (`Stack::sync_signer_trust`).
const SIGNER_TRUST_FILE: &str = "signer-trust.json";
/// The material enrollment the signers last put in force.
const SIGNER_ENROLLMENT_FILE: &str = "signer-enrollment.json";
/// Every material enrollment handed to the signers that some signer may
/// hold in force beyond [`SIGNER_ENROLLMENT_FILE`]: written before the
/// hand-off, pruned once every signer holds a newer one (the one in force
/// stays, so a lost save of the checkpoint is recovered from it).
const ENROLLMENT_HANDOFFS_FILE: &str = "signer-enrollment-handoffs.json";
/// Serializes writes of [`ENROLLMENT_HANDOFFS_FILE`].
static ENROLLMENT_HANDOFFS: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The enrollments in `state`'s [`ENROLLMENT_HANDOFFS_FILE`].
fn enrollment_handoffs(state: &Path) -> OicResult<Vec<MaterialEnrollment>> {
    let path = state.join(ENROLLMENT_HANDOFFS_FILE);
    if path.exists() { read(&path) } else { Ok(Vec::new()) }
}

/// Durably record `enrollment` in [`ENROLLMENT_HANDOFFS_FILE`] before a
/// signer is handed it, so a stop after the signer puts it in force, before
/// [`SIGNER_ENROLLMENT_FILE`] holds it, still opens that signer with it.
pub(crate) fn record_enrollment_handoff(state: &Path, enrollment: &MaterialEnrollment) -> OicResult<()> {
    let _serial = ENROLLMENT_HANDOFFS.lock().map_err(|_| OicError::internal("enrollment hand-off lock poisoned"))?;
    let mut handed = enrollment_handoffs(state)?;
    if !handed.contains(enrollment) {
        handed.push(enrollment.clone());
        replace(&state.join(ENROLLMENT_HANDOFFS_FILE), &handed)?;
    }
    Ok(())
}

/// Drop recorded hand-offs older than `held`, the oldest enrollment epoch
/// any signer holds in force.
fn prune_enrollment_handoffs(state: &Path, held: Epoch) -> OicResult<()> {
    let _serial = ENROLLMENT_HANDOFFS.lock().map_err(|_| OicError::internal("enrollment hand-off lock poisoned"))?;
    let handed = enrollment_handoffs(state)?;
    let kept: Vec<MaterialEnrollment> = handed.iter().filter(|e| e.enrollment_epoch >= held).cloned().collect();
    if kept.len() != handed.len() {
        replace(&state.join(ENROLLMENT_HANDOFFS_FILE), &kept)?;
    }
    Ok(())
}
/// The admin roster the signers put in force, once a roster proposal
/// changed it.
const ADMIN_ROSTER_FILE: &str = "admin-roster.json";

/// Profile label reported by the catalog and the binary; every surface
/// states it.
pub const PROFILE: &str = "DEVELOPMENT-ONLY local simulators / single D1 authority";

/// Owns the exclusive process lock for all local stores. Keep the returned
/// router alive only while this Arc is alive; every route retains it.
pub struct Stack {
    api: Arc<Api<FileAuthorityStore>>,
    chains: Chains,
    provisioned: Provisioned,
    operator_hash: Hash32,
    faults: bool,
    events_public_key: [u8; 32],
    /// DEVELOPMENT-ONLY admin and freeze-responder keys; `None` for installs
    /// bootstrapped before they were kept.
    dev_admin: Option<dev_admin::DevelopmentAdminKeys>,
    /// People taking over from those keys (`admin_people.rs`).
    admin_people: admin_people::AdminPeople,
    /// Super wallet users on the Solana FROST key (see `users.rs`).
    users: Arc<users::LocalUsers>,
    /// Every signer of the install, in participant order. Quorum-signed
    /// signer trust proposals and newer material enrollments reach them
    /// through [`Stack::sync_signer_trust`].
    signers: Vec<Arc<Signer>>,
    /// Where the signer trust configuration the signers put in force is
    /// kept, so a restart opens them with it.
    signer_trust_file: PathBuf,
    /// What `signer_trust_file` durably holds (`None` before the first
    /// write), so a failed write is retried on the next sync.
    signer_trust_saved: std::sync::Mutex<Option<oic_signer::SignerTrustConfig>>,
    /// Where the material enrollment the signers put in force is kept, and
    /// what that file durably holds, as for the trust configuration.
    signer_enrollment_file: PathBuf,
    signer_enrollment_saved: std::sync::Mutex<Option<MaterialEnrollment>>,
    /// Every signer with its DEVELOPMENT domain-local halt (`signers.rs`).
    local_signers: Arc<signers::LocalSigners>,
    /// Where the admin roster the signers put in force is kept, and what
    /// that file durably holds, as for the trust configuration.
    admin_roster_file: PathBuf,
    admin_roster_saved: std::sync::Mutex<Option<oic_signer::AdminRoster>>,
    /// The Solana key's Commonware nodes (`commonware.rs`), when enabled.
    _signer_network: Option<commonware::SignerNetwork>,
    _lock: File,
}

impl Stack {
    /// Open the bootstrapped state at `state` and recover it. Refuses with
    /// `InvalidRequest` when `fail_after_release` is set without
    /// `enable_faults` (the release fault exists only for tests), and fails
    /// when another process holds the lock or a store is torn or rolled back
    /// (`RecoveryRequired`; see
    /// `tests/money_loop.rs::simulator_reopen_recovers_torn_tail_but_rejects_changed_outcome_or_local_rollback`).
    /// `enable_faults` allows the `lose_next_submission_ack` control.
    pub fn open(
        state: &Path,
        enable_faults: bool,
        fail_after_release: bool,
    ) -> OicResult<Arc<Self>> {
        if fail_after_release && !enable_faults {
            return Err(OicError::invalid_request(
                "release fault requires explicit --enable-faults",
            ));
        }
        Self::open_inner_with_fault(state, false, enable_faults, fail_after_release)
    }
    fn open_inner(state: &Path, initial: bool, faults: bool) -> OicResult<Arc<Self>> {
        Self::open_inner_with_fault(state, initial, faults, false)
    }
    fn open_inner_with_fault(
        state: &Path,
        initial: bool,
        faults: bool,
        fail_after_release: bool,
    ) -> OicResult<Arc<Self>> {
        private_directory(state)?;
        // Stores every provisioned installation must have (checked below).
        const PERSISTED: [&str; 7] = [
            "ready.json",
            "authority.json",
            "api.sqlite",
            "coordinator.jsonl",
            "submissions.jsonl",
            "operations.json",
            "ledger-0",
        ];
        if !initial && !state.join("provisioned.json").is_file() {
            // Deletion is only safe advice when no persisted store exists:
            // a directory that lost provisioned.json but kept journals or
            // secrets is an incomplete installation to restore, not a
            // never-provisioned one to discard.
            // Anything besides the key ceremony, its scan anchors, the
            // process lock and set-aside bootstraps is a store (journals,
            // ledgers, generations, simulator chains, secrets), so a store
            // added later can never be missed here.
            let mut residue = false;
            for entry in state.read_dir().map_err(io)? {
                let name = entry.map_err(io)?.file_name();
                let name = name.to_string_lossy();
                if !["key-ceremony.json", "scan-anchors.json", "process.lock", storage::STORAGE_KEY, provision::BOOTSTRAP_LOCK, provision::PENDING_FILE].contains(&name.as_ref())
                    && !name.starts_with("incomplete-bootstrap-")
                {
                    residue = true;
                }
            }
            let ceremony = ["key-ceremony.json", "scan-anchors.json"].iter().any(|n| state.join(n).exists());
            if ceremony && !residue {
                return Err(io(format!(
                    "{} holds the testnet key ceremony but was never provisioned. fix: keep this directory (its key-ceremony.json holds the wallet signing shares; back it up) and rerun bootstrap --network testnet with the same --state; never delete it",
                    state.display()
                )));
            }
            if residue {
                return Err(io(format!(
                    "{} has persisted stores but no provisioned.json; this is an incomplete installation. fix: restore the complete state directory from your copy; do not delete stores or bootstrap again — payment state may be unresolved",
                    state.display()
                )));
            }
            return Err(io(format!(
                "{} was never provisioned (no provisioned.json and no persisted stores). fix: run scripts/local-stack/bootstrap.sh first; if an earlier bootstrap failed before completing, delete this directory and bootstrap again. Never delete a provisioned installation to resolve payment uncertainty",
                state.display()
            )));
        }
        if !initial && !state.join("ready.json").is_file() {
            if state.join(provision::PENDING_FILE).is_file() {
                return Err(io(format!(
                    "{} has provisioned.json but no ready.json: a testnet bootstrap did not finish and this installation never served. fix: rerun bootstrap --network testnet with the same --state and the same --handoff it names in bootstrap-pending.json (it moves the unfinished files aside and keeps key-ceremony.json)",
                    state.display()
                )));
            }
            return Err(io(format!(
                "{} has provisioned.json but no ready.json, and no bootstrap in progress: it may have served, or a simulator bootstrap did not finish. fix: restore ready.json (or the whole state directory) from your copy; do not bootstrap the same directory again, payment state may be unresolved. A simulator install that never started can be replaced by bootstrapping a new directory",
                state.display()
            )));
        }
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(state.join("process.lock"))
            .map_err(io)?;
        lock.try_lock_exclusive().map_err(|_| {
            OicError::new(
                ErrorCode::AuthorityUnavailable,
                "another local-stack process holds the exclusive state lock",
            )
        })?;
        #[derive(serde::Deserialize)]
        struct SchemaProbe {
            schema_version: u16,
        }
        let storage_key = storage_key(state)?;
        let probe: SchemaProbe = read_sealed(&state.join("provisioned.json"), &storage_key, PROVISIONED_PURPOSE)?;
        if probe.schema_version == 1 {
            return Err(OicError::new(
                ErrorCode::RecoveryRequired,
                "local stack storage: this install was provisioned before signers required an admin-signed material enrollment (schema 1), and it cannot be upgraded in place. It holds only development simulator funds and payments, which do not carry over. fix: delete the install directory and run scripts/local-stack/bootstrap.sh again",
            ));
        }
        let raw: Value = read_sealed(&state.join("provisioned.json"), &storage_key, PROVISIONED_PURPOSE)?;
        if raw.get("trust_config").is_some_and(provision::earlier_trust_config) {
            return Err(OicError::new(
                ErrorCode::RecoveryRequired,
                "local stack storage: this install's signers hold a signer trust configuration from before the admin roster, and it cannot be upgraded in place: they bound its hash to its epoch, so they refuse the current shape. It holds only development funds and payments, which do not carry over. fix: delete the install directory and run scripts/local-stack/bootstrap.sh again",
            ));
        }
        let p: Provisioned = serde_json::from_value(raw).map_err(io)?;
        let secrets: Secrets = read(&state.join("secrets.json"))?;
        if p.keys.first().is_some_and(|k| k.backend_id == oic_crypto_provider_dev::BACKEND_ID) {
            return Err(OicError::new(
                ErrorCode::RecoveryRequired,
                "local stack storage: this install's EVM wallet uses the development single-key backend, which the local stack no longer runs (EVM is now cggmp24 2-of-3), and it cannot be converted in place. It holds only development simulator funds and payments, which do not carry over. fix: delete the install directory and run scripts/local-stack/bootstrap.sh again",
            ));
        }
        let dev_admin = dev_admin::DevelopmentAdminKeys::load(state, &p)?;
        let live = p.network != NetworkKind::Simulator;
        // Live: EVM, Solana, Bitcoin, plus XRPL in installs whose key
        // ceremony has an XRPL key. Simulator: EVM and Solana, plus Bitcoin
        // and XRPL in installs that have their simulator seeds.
        let chain_count = match (live, p.ledger_seeds.is_some()) {
            (true, _) if p.keys.len() == 4 => 4,
            (true, _) => 3,
            (false, false) => 2,
            (false, true) => 4,
        };
        let sealing_count = [0, 0, 6, 0, provision::SIMULATOR_SEALING_KEYS][chain_count];
        if p.schema_version != 2
            || p.keys.len() != chain_count
            || p.sealed.len() != chain_count
            || p.wallets.len() != chain_count
            || p.profiles.len() != chain_count
            || p.destinations.len() < chain_count
            || p.assets.len() < chain_count
            || (!live && (secrets.sealing.len() != sealing_count || secrets.identities.len() != p.sealed[0].len()))
        {
            return Err(io("invalid local provisioning format"));
        }
        let signer_count: usize = p.sealed.iter().map(Vec::len).sum();
        if !initial {
            let mut required: Vec<String> = PERSISTED.iter().map(|n| n.to_string()).collect();
            if !live {
                required.extend(["simulator.jsonl".to_string(), "simulator.floor".to_string()]);
            }
            for i in 0..signer_count {
                required.push(format!("ledger-{i}"));
                required.push(format!("generation-{i}.json"));
            }
            for name in required {
                if !state.join(&name).is_file() {
                    return Err(io(format!(
                        "missing persisted {name}; refusing to open a provisioned installation with incomplete stores. fix: restore the complete state directory from your copy; do not delete stores or bootstrap again — payment state may be unresolved"
                    )));
                }
            }
        }
        let environment_id = p.environment_id.clone();
        let ceremony: Option<testnet::KeyCeremonyRecord> = if live {
            Some(read(&state.join(testnet::CEREMONY_FILE))?)
        } else {
            None
        };
        let live_chains = if live {
            // The enrolled profiles commit to these keys; a missing file
            // cannot be regenerated without changing them.
            let keys_file = state.join(testnet::EVIDENCE_KEYS_FILE);
            if !keys_file.is_file() {
                return Err(io(format!(
                    "missing persisted {}; the enrolled chain profiles commit to its evidence keys. fix: restore it from your copy of the state directory",
                    testnet::EVIDENCE_KEYS_FILE
                )));
            }
            let evidence_keys: testnet::EvidenceKeys = read(&keys_file)?;
            let chains = live::LiveChains::connect(live::LiveConfig::from_env(p.network, network::mainnet_enabled(state, p.network)?), &evidence_keys, chain_count == 4)?;
            for (served, enrolled) in chains.profiles().iter().zip(&p.profiles) {
                if served.hash()? != enrolled.hash()? {
                    return Err(OicError::scope(format!(
                        "the RPC endpoint for {} now serves a different chain profile than this install enrolled",
                        enrolled.display_name
                    )));
                }
            }
            Some(chains)
        } else {
            None
        };
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let store = Arc::new(FileAuthorityStore::open_sealed(state.join("authority.json"), None, storage_key.clone()).map_err(migration)?);
        let fence = store.read(|s| s.fence_token)?;
        let authority = Arc::new(Authority::open(
            store,
            fence,
            AuthorityConfig {
                institution_id: inst(),
                environment_id: environment_id.clone(),
                authority_key_id: authority_key_id(),
                admin_keys: admins(&p)?,
                admin_quorum: 2,
                freeze_responders: dev_admin.iter().map(|k| k.responder()).collect(),
                release_receipt_ttl_seconds: 60,
                max_clock_skew_seconds: 30,
            },
            SigningKey::from_bytes(&secrets.authority),
            clock.clone(),
        )?);
        oic_authorization_state::spawn_approval_expiry_sweep(&authority, std::time::Duration::from_secs(5));
        let api_store = Arc::new(ApiStore::open_sealed(state.join("api.sqlite"), inst(), environment_id.clone(), storage_key.clone()).map_err(migration)?);
        // The newest admin-signed enrollment, such as one a token enrolled
        // through `POST /v1/assets/proposals` or a super wallet user produced.
        let enrolled = users::material_enrollment(state, &p.material_enrollment, &api_store)?;
        let signer_trust_file = state.join(SIGNER_TRUST_FILE);
        let signer_trust_saved: Option<oic_signer::SignerTrustConfig> = if signer_trust_file.exists() {
            let saved: serde_json::Value = read(&signer_trust_file)?;
            // Saved before admin rosters (administrators in the signer
            // governance, signed under OIC/SIGNER_TRUST/v2). The signers'
            // trust change stores and the API store hold that configuration
            // and its proposals too, all signed over the earlier encoding.
            if saved.get("governance").is_some_and(|g| g.get("admin_keys").is_some()) {
                return Err(OicError::new(
                    ErrorCode::RecoveryRequired,
                    "local stack storage: this install saved a signer trust configuration before administrators moved to the admin roster, and it cannot be upgraded in place: the signers and the API hold it signed over the earlier encoding. It holds only development funds and payments, which do not carry over. fix: delete the install directory and run scripts/local-stack/bootstrap.sh again",
                ));
            }
            Some(serde_json::from_value(saved).map_err(io)?)
        } else {
            None
        };
        let signer_enrollment_file = state.join(SIGNER_ENROLLMENT_FILE);
        let signer_enrollment_saved: Option<MaterialEnrollment> = if signer_enrollment_file.exists() { Some(read(&signer_enrollment_file)?) } else { None };
        let base_enrollment = signer_enrollment_saved.clone().unwrap_or_else(|| enrolled.clone());
        let admin_roster_file = state.join(ADMIN_ROSTER_FILE);
        let admin_roster_saved: Option<oic_signer::AdminRoster> = if admin_roster_file.exists() { Some(read(&admin_roster_file)?) } else { None };
        let roots = TrustRoots {
            admin_roster: match (&admin_roster_saved, &p.admin_roster) {
                // The roster the signers last put in force; the authority
                // holds the same one in its own store.
                (Some(r), _) | (None, Some(r)) => r.clone(),
                (None, None) => {
                    let admin = dev_admin.as_ref().ok_or_else(|| {
                        OicError::invalid_request("this install predates admin rosters and has no development admin keys to sign one; bootstrap a new install")
                    })?;
                    let mut r = provision::genesis_roster(&p)?;
                    r.administrative_signatures = admin.quorum_sign(&oic_signer::admin_roster_hash(&r)?)?;
                    r
                }
            },
            trust_config: match (&signer_trust_saved, &p.trust_config) {
                // The configuration the signers last put in force: they
                // refuse to open with an older or a newer one.
                (Some(c), _) | (None, Some(c)) => c.clone(),
                (None, None) => {
                    let admin = dev_admin.as_ref().ok_or_else(|| {
                        OicError::invalid_request("this install predates signer trust configurations and has no development admin keys to sign one; bootstrap a new install")
                    })?;
                    let mut c = provision::genesis_trust(&p, authority.verifying_key())?;
                    c.administrative_signatures = admin.quorum_sign(&oic_signer::signer_trust_hash(&c)?)?;
                    c
                }
            },
            // The enrollment the signers last put in force, else (an install
            // before they kept one) the newest; `sync_signer_trust` hands
            // them a newer one through their delayed change path.
            enrolled_materials: Some(base_enrollment.clone()),
            max_clock_skew_seconds: 30,
        };
        // Every other configuration the signers may hold, oldest first: the
        // provisioned one and each the API handed them. A stop after a
        // signer put one in force but before `sync_signer_trust` saved it
        // leaves the file behind that signer's ledger floor, and a signer
        // that refused one the others took stays behind it; each signer
        // opens with the one it holds.
        let mut other_trust: Vec<oic_signer::SignerTrustConfig> = api_store
            .signer_trust_proposal_records()?
            .iter()
            .filter_map(oic_service_api::ConfigurationProposal::signed_signer_trust)
            .chain(p.trust_config.clone())
            .filter(|c| *c != roots.trust_config)
            .collect();
        other_trust.sort_by_key(|c| c.config_epoch);
        other_trust.dedup();
        // The same for admin rosters: the provisioned one and each the API
        // handed the signers.
        let mut other_rosters: Vec<oic_signer::AdminRoster> = api_store
            .admin_roster_proposal_records()?
            .iter()
            .filter_map(oic_service_api::ConfigurationProposal::signed_admin_roster)
            .chain(p.admin_roster.clone())
            .filter(|r| *r != roots.admin_roster)
            .collect();
        other_rosters.sort_by_key(|r| r.roster_epoch);
        other_rosters.dedup();
        // The same for material enrollments: the provisioned one, the
        // newest, and each recorded as handed to the signers.
        let mut other_enrollments: Vec<MaterialEnrollment> = enrollment_handoffs(state)?
            .into_iter()
            .chain([p.material_enrollment.clone(), enrolled.clone()])
            .filter(|e| *e != base_enrollment)
            .collect();
        other_enrollments.sort_by_key(|e| e.enrollment_epoch);
        other_enrollments.dedup();
        let adapter_list = adapters_for_profiles(&p.profiles)?;
        let mut signers = Vec::new();
        let mut local_signers = Vec::new();
        let mut identities = BTreeMap::new();
        // The Solana FROST validators, for super wallet users (`users.rs`).
        let mut validators = Vec::new();
        let fail = Arc::new(AtomicBool::new(fail_after_release));
        for (key_index, key) in p.keys.iter().enumerate() {
            // Build every participant's provider first: cggmp24 instances
            // must know each other's identity keys before they sign.
            let mut providers: Vec<Arc<dyn CryptoProvider>> = Vec::new();
            let mut cggmp: Vec<Arc<Cggmp24Secp256k1Provider>> = Vec::new();
            for (share_index, (participant, _)) in p.sealed[key_index].iter().enumerate() {
                let i = signers.len() + share_index;
                let provider: Arc<dyn CryptoProvider> = match &ceremony {
                    // cggmp24 2-of-3: the EVM key.
                    None if key_index == 0 => {
                        let provider = Arc::new(provision::evm_provider(participant, secrets.sealing[i], secrets.identities[share_index])?);
                        identities.insert(participant.clone(), provider.identity_public_key()?);
                        cggmp.push(provider.clone());
                        provider
                    }
                    // DEVELOPMENT 1-of-1: the Bitcoin key.
                    None if key.backend_id == oic_crypto_provider_dev::BACKEND_ID => {
                        Arc::new(DevSingleKeyProvider::with_os_rng(key.scheme, secrets.sealing[i])?)
                    }
                    // Super wallet users sign on the Solana key only.
                    None if key_index == 1 => {
                        let frost = users::provider(state, &secrets.sealing[i], participant, i, &authority)?;
                        validators.push(frost.clone());
                        frost
                    }
                    None => Arc::new(FrostEd25519Provider::with_os_rng(participant.clone(), secrets.sealing[i])?),
                    Some(c) => {
                        let share = c
                            .keys
                            .get(key_index)
                            .and_then(|k| k.shares.get(share_index))
                            .filter(|s| &s.participant_id == participant)
                            .ok_or_else(|| io("key-ceremony.json does not match the provisioned shares"))?;
                        match share.identity_seed {
                            Some(seed) => {
                                let provider = Arc::new(Cggmp24Secp256k1Provider::for_scheme(
                                    key.scheme,
                                    participant.clone(),
                                    share.sealing_key,
                                    Box::new(rand::rngs::OsRng),
                                )?);
                                provider.set_identity_key(seed);
                                identities.insert(participant.clone(), provider.identity_public_key()?);
                                cggmp.push(provider.clone());
                                provider
                            }
                            // Super wallet users sign on the Solana key only.
                            None if key_index == 1 => {
                                let frost = users::provider(state, &share.sealing_key, participant, i, &authority)?;
                                validators.push(frost.clone());
                                frost
                            }
                            None => Arc::new(FrostEd25519Provider::with_os_rng(participant.clone(), share.sealing_key)?),
                        }
                    }
                };
                providers.push(provider);
            }
            for a in &cggmp {
                for b in &cggmp {
                    if a.participant() != b.participant() {
                        a.set_peer_identity(b.participant(), b.identity_public_key()?)?;
                    }
                }
            }
            for ((participant, sealed), provider) in p.sealed[key_index].iter().zip(providers) {
                let i = signers.len();
                let ledger = Arc::new(FileLedger::open_fenced(
                    state.join(format!("ledger-{i}")),
                    Arc::new(AuthorityLedgerMark {
                        authority: authority.clone(),
                        ledger_id: format!("local-signer-ledger-{i}"),
                    }),
                )?);
                let generations = Arc::new(FileGenerationStore::new(state.join(format!("generation-{i}.json"))));
                let open = |roster: &oic_signer::AdminRoster, trust_config: &oic_signer::SignerTrustConfig, enrollment: &MaterialEnrollment| {
                    Signer::open(
                        SignerIdentity {
                            participant_id: participant.clone(),
                            institution_id: inst(),
                            environment_id: environment_id.clone(),
                        },
                        TrustRoots {
                            admin_roster: roster.clone(),
                            trust_config: trust_config.clone(),
                            enrolled_materials: Some(enrollment.clone()),
                            ..roots.clone()
                        },
                        BTreeMap::from([(p.profiles[key_index].adapter_id.clone(), adapter_list[key_index].clone())]),
                        provider.clone(),
                        ledger.clone(),
                        generations.clone(),
                    )
                };
                // A refused open changes no floor, so the next candidate
                // is tried from the same ledger state; the first error
                // stands when none is the one this signer holds. Besides a
                // pair the ledger refuses (RecoveryRequired), a pair whose
                // enrollment lacks its configuration's quorum
                // (InvalidSignature) is a mixed checkpoint: a stop between
                // saving the configuration and the enrollment it needs.
                let mut opened = open(&roots.admin_roster, &roots.trust_config, &base_enrollment);
                let (other_trust, other_enrollments, base_enrollment) = (&other_trust, &other_enrollments, &base_enrollment);
                let candidates = std::iter::once(&roots.admin_roster)
                    .chain(&other_rosters)
                    .flat_map(|r| {
                        std::iter::once(&roots.trust_config)
                            .chain(other_trust)
                            .flat_map(move |c| std::iter::once(base_enrollment).chain(other_enrollments).map(move |e| (r, c, e)))
                    })
                    .skip(1);
                for (r, c, e) in candidates {
                    if !matches!(&opened, Err(e) if matches!(e.code, ErrorCode::RecoveryRequired | ErrorCode::InvalidSignature)) {
                        break;
                    }
                    if let Ok(s) = open(r, c, e) {
                        opened = Ok(s);
                    }
                }
                let signer = Arc::new(opened?
                .with_trust_change_store(Arc::new(oic_signer::FileTrustChangeStore::new(state.join(format!("trust-changes-{i}.cbor")))))?);
                signer.load_key(key, sealed)?;
                let local = signers::LocalSigner::open(state, i, signer.clone(), key.clone(), clock.now())?;
                local_signers.push(local);
                signers.push(signer);
            }
        }
        for a in &signers {
            for b in &signers {
                if a.identity().participant_id != b.identity().participant_id {
                    a.set_peer_generation(&b.identity().participant_id, b.generation())?;
                }
            }
        }
        // The Solana key's signers (index 1).
        let frost_range = p.sealed[0].len()..p.sealed[0].len() + p.sealed[1].len();
        let mut inner: Vec<Arc<dyn SignerEndpoint>> = signers.iter().map(|s| Arc::new(InProcessSigner(s.clone())) as Arc<dyn SignerEndpoint>).collect();
        let signer_network = if !initial && commonware::enabled()? {
            let admin = dev_admin.as_ref().ok_or_else(|| OicError::invalid_request("OIC_SIGNER_NETWORK=commonware needs the development admin keys to sign the node roster; this install predates them"))?;
            let (network, remote) = commonware::start(commonware::Setup {
                state,
                key: &p.keys[1],
                signers: &signers[frost_range.clone()],
                admins: oic_membership::AdminTrust {
                    threshold: 2,
                    credentials: p.admins.iter().map(|(id, k)| (id.clone(), PublicKey { scheme: SchemeId::Ed25519Pure, bytes: k.clone() })).collect(),
                },
                sign: &|hash| admin.quorum_sign(hash),
                clock: clock.clone(),
            })?;
            inner.splice(frost_range.clone(), remote);
            Some(network)
        } else {
            None
        };
        let endpoints = inner
            .into_iter()
            .zip(&local_signers)
            .map(|(inner, local)| Arc::new(ReleaseFault { inner, fail: fail.clone(), domain: local.clone() }) as Arc<dyn SignerEndpoint>)
            .collect();
        // Super wallet users sign with the Solana key only.
        let frost_signers = signers[frost_range].iter().cloned();
        let users = users::LocalUsers::open(state, &p, &p.keys[1], validators.into_iter().zip(frost_signers).collect(), &signers, api_store.clone(), enrolled.clone())?;
        let desk = users.desk(api_store.clone());
        let coordinator = Arc::new(
            Coordinator::new(
                authority.clone(),
                endpoints,
                adapter_list.clone(),
                clock.clone(),
                Arc::new(FileOperationStore::open_sealed(state.join("coordinator.jsonl"), storage_key.clone()).map_err(migration)?),
            )?
            .with_participant_identities(identities)
            .with_user_endpoints(desk.clone()),
        );
        // A previous process may have stopped mid-session: abort what never
        // reached release, mark the rest ISSUANCE_UNKNOWN (RFC 0003 §10).
        if let Some(e) = coordinator.recover().into_iter().find_map(|r| r.error) {
            return Err(e);
        }
        let reconciler = Arc::new(Reconciler::open(
            Arc::new(OperationsStore::open_sealed(state.join("operations.json"), storage_key.clone()).map_err(migration)?),
            inst(),
            environment_id.clone(),
            KeyId::unchecked("local-reconciler-events"),
            SigningKey::from_bytes(&secrets.events),
        )?);
        let mut broadcaster = Broadcaster::new(
            authority.clone(),
            Arc::new(FileSubmissionStore::open_sealed(state.join("submissions.jsonl"), storage_key.clone()).map_err(migration)?),
            clock.clone(),
        );
        let mut catalog = Catalog::default();
        let mut scan_movers: BTreeMap<ChainProfileId, Arc<dyn oic_service_api::ScanMover>> = BTreeMap::new();
        let chains = match &live_chains {
            None => {
                let ledgers = match p.ledger_seeds {
                    Some((bitcoin_seed, xrpl_seed)) => Some(chain::LedgerSetup {
                        bitcoin_seed,
                        xrpl_seed,
                        bitcoin_script: p.wallets[2].address.0.clone(),
                        xrpl_account: p.wallets[3].address.as_slice().try_into().map_err(io)?,
                    }),
                    None => None,
                };
                let durable = chain::DurableChains::open(
                    &state.join("simulator.jsonl"),
                    chain::SimSetup {
                        genesis: p.genesis,
                        seeds: p.simulator_seeds,
                        evm_wallet: p.wallets[0].address.as_slice().try_into().map_err(io)?,
                        solana_wallet: p.wallets[1].address.as_slice().try_into().map_err(io)?,
                        ledgers,
                    },
                )?;
                let sims = durable.simulators()?;
                for (i, chain) in Chain::ALL.iter().take(chain_count).enumerate() {
                    broadcaster.register_network(
                        p.profiles[i].clone(),
                        adapter_list[i].clone(),
                        durable.client(*chain, clock.clone())?,
                    )?;
                }
                let mut evidence: Vec<Arc<dyn oic_service_builder::EvidenceSource>> = vec![
                    Arc::new(oic_service_builder::EvmSimulatorEvidence(sims.evm)),
                    Arc::new(oic_service_builder::SolanaSimulatorEvidence(sims.solana)),
                ];
                evidence.extend(sims.bitcoin.map(|b| Arc::new(oic_service_builder::BitcoinSimulatorEvidence(b)) as Arc<dyn oic_service_builder::EvidenceSource>));
                evidence.extend(sims.xrpl.map(|x| Arc::new(oic_service_builder::XrplSimulatorEvidence(x)) as Arc<dyn oic_service_builder::EvidenceSource>));
                let solana = durable.simulators()?.solana;
                scan_movers.insert(p.profiles[1].chain_profile_id.clone(), Arc::new(SimulatorMover(SolanaBlocks(solana))));
                for (profile, source) in p.profiles.iter().zip(evidence) {
                    catalog.evidence.insert(profile.chain_profile_id.clone(), source);
                }
                Chains::Simulator(durable)
            }
            Some(c) => {
                for (i, client) in c.clients().into_iter().enumerate() {
                    broadcaster.register_network(p.profiles[i].clone(), adapter_list[i].clone(), client)?;
                }
                let solana_rpc = || oic_service_chain_rpc::jsonrpc::Endpoint::new(c.config.solana_devnet_rpc.clone(), std::time::Duration::from_secs(20));
                let scanned = reconciler.export()?.scanned_blocks;
                let resume = |i: usize| scanned.get(&p.profiles[i].chain_profile_id).and_then(|b| b.last_key_value()).map(|(h, _)| *h).unwrap_or(0);
                // The reconciler's anchor wins: a re-anchor moves it past the
                // one recorded at bootstrap.
                let solana_anchor = reconciler
                    .export()?
                    .anchors
                    .get(&p.profiles[1].chain_profile_id)
                    .cloned()
                    .or_else(|| p.anchors.iter().find(|(id, _, _)| id == &p.profiles[1].chain_profile_id).map(|(_, h, hash)| (*h, hash.clone())))
                    .ok_or_else(|| io("testnet install has no Solana scan anchor"))?;
                // Tokens enrolled after bootstrap join through `track` in
                // sync_live; the file keeps the slot each one joined at.
                let solana = Arc::new(
                    live::SolanaWatchedBlocks::new(c.solana.clone(), solana_rpc()?, p.wallets[1].address.as_slice(), &p.assets, solana_anchor)?
                        .with_enrolled(state.join(live::SOLANA_WATCH_FILE), resume(1))?,
                );
                let mut sources = vec![
                    Arc::new(live::Paced::new(c.evm.clone()).resume_from(resume(0))),
                    Arc::new(live::Paced::new(solana.clone()).with_step(5_000).resume_from(resume(1))),
                    Arc::new(live::Paced::new(c.bitcoin.clone()).resume_from(resume(2))),
                ];
                if let Some(xrpl) = &c.xrpl {
                    sources.push(Arc::new(live::Paced::new(xrpl.clone()).resume_from(resume(3))));
                    catalog.evidence.insert(p.profiles[3].chain_profile_id.clone(), Arc::new(live::XrplRpcEvidence { client: xrpl.clone() }));
                }
                catalog.evidence.insert(
                    p.profiles[0].chain_profile_id.clone(),
                    Arc::new(live::EvmRpcEvidence { client: c.evm.clone(), blocks: sources[0].clone(), reconciler: reconciler.clone() }),
                );
                catalog.evidence.insert(
                    p.profiles[1].chain_profile_id.clone(),
                    Arc::new(live::SolanaRpcEvidence { client: c.solana.clone(), rpc: solana_rpc()? }),
                );
                catalog.evidence.insert(
                    p.profiles[2].chain_profile_id.clone(),
                    Arc::new(live::BitcoinRpcEvidence { client: c.bitcoin.clone() }),
                );
                scan_movers.insert(p.profiles[1].chain_profile_id.clone(), Arc::new(live::SolanaMover { watched: solana.clone(), paced: sources[1].clone() }));
                Chains::Live(LiveState { sources, solana, last: std::sync::Mutex::new(None), failed: std::sync::Mutex::new(None) })
            }
        };
        broadcaster.recover()?;
        // Live balance reads and token lookups; simulators, Bitcoin and XRPL
        // have no token directory.
        let mut tokens: BTreeMap<NetworkId, Arc<dyn TokenDirectory>> = BTreeMap::new();
        if let Some(c) = &live_chains {
            tokens.insert(c.evm.token_network(), c.evm.clone());
            tokens.insert(c.solana.token_network(), c.solana.clone());
        }
        catalog.vaults.insert(vault_id(), vault_in(&environment_id));
        for (i, adapter) in adapter_list.iter().enumerate() {
            catalog
                .wallets
                .insert(p.wallets[i].chain_wallet_id.clone(), p.wallets[i].clone());
            catalog
                .keys
                .insert(p.keys[i].key_id.clone(), p.keys[i].clone());
            catalog.profiles.insert(
                p.profiles[i].chain_profile_id.clone(),
                p.profiles[i].clone(),
            );
            catalog
                .adapters
                .insert(p.profiles[i].adapter_id.clone(), adapter.clone());
            catalog.participants.insert(
                p.keys[i].key_id.clone(),
                p.sealed[i]
                    .iter()
                    .take(p.keys[i].threshold as usize)
                    .map(|(id, _)| id.clone())
                    .collect(),
            );
        }
        for asset in &p.assets {
            catalog.assets.insert(asset.asset_id.clone(), asset.clone());
        }
        for destination in &p.destinations {
            catalog.destinations.insert(
                (destination.destination_id.clone(), destination.version),
                destination.clone(),
            );
        }
        let credentials = [
            (
                &secrets.console,
                proposer(),
                // The console's server bridge proposes for the member who is
                // signed in, and enrolls super wallet users.
                vec![Scope::Read, Scope::Propose, Scope::ProposeForMembers, Scope::Submit, Scope::ManageUsers],
            ),
            (
                &secrets.reader,
                CredentialId::unchecked("local-observer"),
                vec![Scope::Read],
            ),
            (
                &secrets.approval,
                approver(),
                vec![Scope::Read, Scope::Approve],
            ),
        ]
        .into_iter()
        // Administer and recover gate the configuration-proposal, vault,
        // freeze, and halt routes; approving a proposal still needs the
        // administrative quorum's signatures, which this bearer is not.
        .chain(secrets.administrator.as_ref().map(|token| {
            (token, administrator(), vec![Scope::Read, Scope::Administer, Scope::Recover])
        }))
        .chain(secrets.auditor.as_ref().map(|token| (token, auditor(), vec![Scope::Read, Scope::Audit])))
        .map(|(token, id, scopes)| ApiCredential {
            token_hash: oic_canonical_encoding::sha256(token.as_bytes()),
            credential_id: id,
            vaults: vec![vault_id()],
            scopes,
        })
        .collect();
        let local_signers = Arc::new(signers::LocalSigners { signers: local_signers, authority: authority.clone(), commonware: signer_network.is_some() });
        let api = Arc::new(Api {
            store: api_store,
            coordinator,
            broadcaster: Arc::new(broadcaster),
            reconciler,
            catalog,
            credentials,
            approvers: approver_credentials(&p)?,
            clock,
            users: Some(desk),
            tokens,
            checks: oic_service_api::PreSignChecks::from_env()?,
            // Co-resident in-process signers run no signer-core ceremonies.
            ceremonies: None,
            scan_movers,
            signer_domains: Some(local_signers.clone() as Arc<dyn oic_service_api::SignerDomains>),
            wallet_locks: Default::default(),
        });
        users.bind(&api);
        api.install_material_enrollment(&enrolled)?;
        api.install_signer_trust(&signers[0].trust_config())?;
        protect_files(state)?;
        let stack = Arc::new(Self {
            api,
            chains,
            provisioned: p,
            operator_hash: oic_canonical_encoding::sha256(secrets.operator.as_bytes()),
            faults,
            events_public_key: SigningKey::from_bytes(&secrets.events)
                .verifying_key()
                .to_bytes(),
            dev_admin,
            admin_people: admin_people::AdminPeople::open(state)?,
            users,
            signers,
            signer_trust_file,
            signer_trust_saved: std::sync::Mutex::new(signer_trust_saved),
            signer_enrollment_file,
            signer_enrollment_saved: std::sync::Mutex::new(signer_enrollment_saved),
            local_signers,
            admin_roster_file,
            admin_roster_saved: std::sync::Mutex::new(admin_roster_saved),
            _signer_network: signer_network,
            _lock: lock,
        });
        if let Err(e) = stack.sync_signer_trust() {
            eprintln!("oic-local-stack: handing signer trust changes and enrollments to the signers: {e}");
        }
        if live && !initial {
            spawn_live_scanner(&stack);
        }
        Ok(stack)
    }
    /// Hand every quorum-signed signer trust proposal the signers do not
    /// hold yet to each signer, in epoch order, and the newest material
    /// enrollment (an activated asset proposal advances the API's), then put
    /// due ones in force.
    ///
    /// Each signer checks the quorum and order again and enforces the
    /// expansion delay on its own clock; it keeps a scheduled change in its
    /// trust change store, so a restart keeps the activation time. Whenever
    /// the configuration in force differs from what `signer-trust.json`
    /// holds it is written there (again after a failed write), and the next
    /// open uses it; the enrollment in force goes to
    /// `signer-enrollment.json` the same way, so a restart never opens the
    /// signers with an enrollment they have not put in force (they refuse
    /// it while a delay is set). Runs at open and after every request.
    ///
    /// Verify: `cargo test -p oic-service-local-stack --test money_loop signer_trust`
    pub fn sync_signer_trust(&self) -> OicResult<()> {
        // Held for the whole sync, so the in-force snapshots below and their
        // writes cannot interleave with another request's sync and save an
        // older epoch over a newer one.
        let mut trust_saved = self.signer_trust_saved.lock().map_err(|_| OicError::internal("signer trust save lock poisoned"))?;
        let mut enrollment_saved = self.signer_enrollment_saved.lock().map_err(|_| OicError::internal("signer enrollment save lock poisoned"))?;
        let mut roster_saved = self.admin_roster_saved.lock().map_err(|_| OicError::internal("admin roster save lock poisoned"))?;
        // Due proposals go in force in the API first, the moment the
        // signers would put them in force, so the API never accepts a
        // replacement at an epoch the signers already filled.
        self.api.activate_due_admin_roster()?;
        self.api.activate_due_signer_trust()?;
        let now = self.api.clock.now();
        let mut signed: Vec<oic_signer::SignerTrustConfig> =
            self.api.signer_trust_proposal_records()?.iter().filter_map(oic_service_api::ConfigurationProposal::signed_signer_trust).collect();
        signed.sort_by_key(|c| c.config_epoch);
        let mut rosters: Vec<oic_signer::AdminRoster> =
            self.api.admin_roster_proposal_records()?.iter().filter_map(oic_service_api::ConfigurationProposal::signed_admin_roster).collect();
        rosters.sort_by_key(|r| r.roster_epoch);
        let enrollment = self.api.store.material_enrollment()?;
        // A refused change (say a configuration the signers' older enrollment
        // lacks a quorum for) must not stop the others: due changes go in
        // force first, every proposal is tried, and the first error is
        // returned after the state in force is saved.
        let mut first_error = None;
        let mut note = |r: OicResult<()>| {
            if let Err(e) = r {
                first_error.get_or_insert(e);
            }
        };
        let mut selected = signed.iter().map(oic_signer::signer_trust_hash).collect::<OicResult<std::collections::BTreeSet<Hash32>>>()?;
        for r in &rosters {
            selected.insert(oic_signer::admin_roster_hash(r)?);
        }
        let deliver = |signer: &Signer, note: &mut dyn FnMut(OicResult<()>)| {
            // The roster first: signer trust configurations and enrollments
            // are checked against the roster in force.
            for roster in &rosters {
                if roster.roster_epoch.0 == signer.admin_roster().roster_epoch.0 + 1 {
                    note(signer.propose_trust_change(oic_signer::TrustChange::AdminRoster(Box::new(roster.clone())), now).map(|_| ()));
                }
            }
            for config in &signed {
                let in_force = signer.trust_config().config_epoch;
                if config.config_epoch.0 == in_force.0 + 1 {
                    note(signer.propose_trust_change(oic_signer::TrustChange::SignerTrust(Box::new(config.clone())), now).map(|_| ()));
                }
            }
        };
        let state = self.signer_enrollment_file.parent().ok_or_else(|| OicError::internal("state directory"))?;
        if let Some(e) = &enrollment {
            if self.signers.iter().any(|s| s.material_enrollment().is_some_and(|held| held.enrollment_epoch < e.enrollment_epoch)) {
                record_enrollment_handoff(state, e)?;
            }
        }
        for signer in &self.signers {
            if let Some(e) = &enrollment {
                if signer.material_enrollment().is_some_and(|held| held.enrollment_epoch < e.enrollment_epoch) {
                    note(signer.propose_trust_change(oic_signer::TrustChange::MaterialEnrollment(e.clone()), now).map(|_| ()));
                }
            }
            // The API's proposals first: one the API selected at the same
            // epoch replaces a schedule it superseded (say the process
            // stopped between the API's commit and this hand-off).
            deliver(signer, &mut note);
            // A schedule the API rejected (superseded, or refused against
            // a newer enrollment) must never go in force: drop it before
            // activating due changes.
            let mut discarded = true;
            for o in signer.scheduled_trust_changes() {
                if o.kind != oic_signer::TrustChangeKind::MaterialEnrollment && !selected.contains(&o.hash) {
                    let r = signer.discard_scheduled_trust_change(o.kind, o.hash, "the API rejected this proposal").map(|_| ());
                    discarded &= r.is_ok();
                    note(r);
                }
            }
            // A schedule whose discard failed is still held: nothing goes
            // in force on this signer until the next sync discards it.
            if !discarded {
                continue;
            }
            note(signer.activate_due_trust_changes(now).map(|_| ()));
            // The next epoch, after one went in force above.
            deliver(signer, &mut note);
        }
        let roster = self.signers[0].admin_roster();
        if roster_saved.as_ref() != Some(&roster) {
            replace(&self.admin_roster_file, &roster)?;
            *roster_saved = Some(roster);
        }
        let in_force = self.signer_trust_config();
        if trust_saved.as_ref() != Some(&in_force) {
            replace(&self.signer_trust_file, &in_force)?;
            *trust_saved = Some(in_force);
        }
        if let Some(in_force) = self.signers[0].material_enrollment() {
            if enrollment_saved.as_ref() != Some(&in_force) {
                replace(&self.signer_enrollment_file, &in_force)?;
                *enrollment_saved = Some(in_force);
            }
        }
        if let Some(held) = self.signers.iter().filter_map(|s| s.material_enrollment().map(|e| e.enrollment_epoch)).min() {
            prune_enrollment_handoffs(state, held)?;
        }
        first_error.map_or(Ok(()), Err)
    }
    /// The signer trust configuration the signers hold in force.
    fn signer_trust_config(&self) -> oic_signer::SignerTrustConfig {
        self.signers[0].trust_config()
    }
    /// The HTTP router: the `oic-service-api` routes merged with the
    /// `/local/v1/*` extensions. Every request first advances the
    /// simulators to the current time. Keep this `Arc` alive while serving.
    pub fn router(self: &Arc<Self>) -> axum::Router {
        http::router(self.clone())
    }
    /// Authenticated HTTP read model. It contains no bearer, sealing key,
    /// signing share, approver private key, or optimistic local custody truth.
    /// `policy` is the policy in force now: the provisioned one until an
    /// admin-quorum policy proposal activates, then that one, so a console
    /// policy editor builds on the current rules. `wallets` lists the
    /// provisioned wallets and every API-enrolled one, such as a super
    /// wallet user's, so the console can send from it. `destinations` holds
    /// the newest version of each that the signers hold: one activated by
    /// proposal is listed once a material enrollment proposal
    /// (`POST /v1/material-enrollment/proposals`) put it in force.
    /// `signer_assets`
    /// lists the asset IDs the running signers can sign for: those in the
    /// material enrollment the signers hold in force, so a token enrolled
    /// while a privilege-expansion delay runs is missing until it passes,
    /// and a console shows it as pending instead of offering a send. `signer_trust_config`
    /// is the admin-signed signer governance, verifier builds and chain
    /// profiles the signers hold in force (`oic_signer::SignerTrustConfig`);
    /// pending changes are at `GET /v1/signer-trust`.
    ///
    /// Verify: `cargo test -p oic-service-local-stack --test money_loop`
    pub fn catalog(&self) -> OicResult<Value> {
        let p = &self.provisioned;
        let backend_limits = match p.network {
            NetworkKind::Simulator if p.ledger_seeds.is_some() => json!({"evm":"cggmp24 2-of-3 threshold ECDSA, co-resident in one development process","solana":"FROST 2-of-3, co-resident in one development process","bitcoin":"DEVELOPMENT 1-of-1 secp256k1 (P2WPKH)","xrpl":"FROST Ed25519 2-of-3, co-resident in one development process","recovery":"local files only; no independent rollback witness"}),
            NetworkKind::Simulator => json!({"evm":"cggmp24 2-of-3 threshold ECDSA, co-resident in one development process","solana":"FROST 2-of-3, co-resident in one development process","recovery":"local files only; no independent rollback witness"}),
            _ if p.keys.len() == 4 => json!({"evm":"cggmp24 2-of-3 threshold ECDSA, co-resident in one process","solana":"FROST Ed25519 2-of-3, co-resident in one process","bitcoin":"cggmp24 2-of-3 threshold ECDSA (P2WPKH), co-resident in one process","xrpl":"FROST Ed25519 2-of-3, co-resident in one process","recovery":"local files only; no independent rollback witness"}),
            _ => json!({"evm":"cggmp24 2-of-3 threshold ECDSA, co-resident in one process","solana":"FROST Ed25519 2-of-3, co-resident in one process","bitcoin":"cggmp24 2-of-3 threshold ECDSA (P2WPKH), co-resident in one process","recovery":"local files only; no independent rollback witness"}),
        };
        let policy = self.api.coordinator.authority().active_policy().ok().flatten().unwrap_or_else(|| p.policy.clone());
        // Provisioned wallets first, in provisioning order (the console's
        // default source is the first active one), then enrolled ones.
        let mut wallets = p.wallets.clone();
        wallets.extend(self.api.wallets()?.into_iter().filter(|w| p.wallets.iter().all(|x| x.chain_wallet_id != w.chain_wallet_id)));
        // Only destinations the signers hold can be paid; provisioned ones
        // first, in provisioning order.
        let held: Vec<_> = self.signers.iter().map(|s| s.material_enrollment().map(|e| e.destinations).unwrap_or_default()).collect();
        let mut destinations = self.api.destinations()?;
        destinations.retain(|d| oic_policy_kernel::destination_hash(d).is_ok_and(|h| held.iter().all(|set| set.contains(&h))));
        destinations.sort_by_key(|d| p.destinations.iter().position(|x| x.destination_id == d.destination_id).unwrap_or(usize::MAX));
        // Registry assets the running signers can sign for; an enrolled token
        // missing here waits for the signers to put its enrollment in force.
        let held = self.signers[0].material_enrollment().map(|e| e.assets).unwrap_or_default();
        let signer_assets: Vec<AssetId> = self
            .api
            .credentials
            .iter()
            .find(|c| c.scopes.contains(&Scope::Read))
            .and_then(|c| self.api.list_assets(c).ok())
            .unwrap_or_default()
            .into_iter()
            .map(|e| e.asset)
            .chain(p.assets.iter().cloned())
            .filter(|a| oic_policy_kernel::asset_hash(a).is_ok_and(|h| held.contains(&h)))
            .map(|a| a.asset_id)
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        let reanchorable: Vec<&ChainProfileId> = self.api.scan_movers.keys().collect();
        Ok(json!({"reanchorable_profiles":reanchorable,"signer_assets":signer_assets,"schema_version":1,"profile":profile_label(p.network),"network":p.network,"mainnet":p.network == NetworkKind::Mainnet,"audit_notice":AUDIT_NOTICE,"institution_id":inst(),"environment_id":p.environment_id,"proposer_credential_id":proposer(),"approver_credential_id":approver(),"vaults":[vault_in(&p.environment_id)],"wallets":wallets,"assets":p.assets,"destinations":destinations,"profiles":p.profiles,"signer_trust_config":self.signer_trust_config(),"admin_roster":self.signers[0].admin_roster(),"keys":p.keys,"policy":policy,"event_verifying_key":hex::encode(self.events_public_key),"authority_verifying_key":hex::encode(self.api.coordinator.authority().verifying_key().to_bytes()),"backend_limits":backend_limits}))
    }
    fn enroll(&self) -> OicResult<()> {
        for wallet in &self.provisioned.wallets {
            let assets: Vec<Asset> = self.provisioned.assets.iter().filter(|a| a.network_id == wallet.network_id).cloned().collect();
            self.monitor(wallet, &assets)?;
        }
        Ok(())
    }
    /// Enroll `wallet`'s address with the reconciler for `assets` (its
    /// network's native coin and tokens) and
    /// activate it, so deposits post to the journal and checkpoints include
    /// it. Safe to repeat: an enrolled address is kept and an active one is
    /// not activated again.
    ///
    /// Verify: `cargo test -p oic-service-local-stack --test money_loop super_wallet`
    pub(crate) fn monitor(&self, wallet: &ChainWallet, assets: &[Asset]) -> OicResult<()> {
        let id = DepositAddressId::unchecked(wallet.chain_wallet_id.to_string());
        self.api.reconciler.enroll(
            DepositAddress {
                deposit_address_id: id.clone(),
                institution_id: inst(),
                environment_id: self.provisioned.environment_id.clone(),
                vault_id: wallet.vault_id.clone(),
                chain_wallet_id: Some(wallet.chain_wallet_id.clone()),
                chain_profile_id: wallet.chain_profile_id.clone(),
                network_id: wallet.network_id.clone(),
                address: wallet.address.clone(),
                address_display: wallet.address_display.clone(),
                custody: AddressCustody::Controlled,
                supported_assets: assets.iter().map(|a| a.asset_id.clone()).collect(),
                routing_reference: None,
                state: DepositAddressState::Inactive,
                created_at: self.api.clock.now(),
                retired_at: None,
            },
            assets,
            Amount::ZERO,
        )?;
        let active = self.api.reconciler.export()?.enrollments.get(&id).is_some_and(|e| e.address.state == DepositAddressState::Active);
        if active {
            return Ok(());
        }
        let step = Some(ActivationStep {
            committed_at: self.api.clock.now(),
            commitment: oic_canonical_encoding::sha256(&serde_json::to_vec(wallet).map_err(io)?),
            actor: "DEVELOPMENT single-machine bootstrap; not an independent-domain ceremony".into(),
        });
        self.api.reconciler.activate(AddressActivation {
            deposit_address_id: id,
            public_key_agreement: step.clone(),
            asset_network_configuration: step.clone(),
            recovery_metadata: step.clone(),
            monitoring_registration: step,
        })?;
        Ok(())
    }
    /// What `/local/v1/status` returns. A live stack answers from the
    /// background scanner's last result (see `scanned_at`), so console polls
    /// add no RPC load; it syncs here only before the first scan finished.
    /// The simulator syncs on every call. When the newest background
    /// refresh failed, the last good snapshot comes back with
    /// `refresh_failed: {at, error}`, so a stale answer is never silent.
    pub(crate) fn status(&self) -> OicResult<Value> {
        if let Chains::Live(live) = &self.chains {
            if let Some(mut v) = live.last.lock().map_err(|_| OicError::internal("live status lock"))?.clone() {
                let failed = live.failed.lock().map_err(|_| OicError::internal("live status lock"))?.clone();
                v["refresh_failed"] = failed.map_or(Value::Null, |(at, error)| json!({"at": at, "error": error}));
                return Ok(v);
            }
        }
        self.sync()
    }
    fn sync(&self) -> OicResult<Value> {
        match &self.chains {
            Chains::Simulator(durable) => self.sync_simulator(durable),
            Chains::Live(live) => self.sync_live(live),
        }
    }
    /// Poll every submitted operation's chain status. A failing family does
    /// not stop the others; the first error is returned after all ran.
    fn poll_submissions(&self) -> OicResult<()> {
        let families = self
            .api
            .coordinator
            .authority()
            .store()
            .read(|s| s.families.keys().cloned().collect::<Vec<_>>())?;
        let mut first = None;
        for family in families {
            let polled = match self.api.broadcaster.record(&family) {
                Ok(Some(_)) => self.api.broadcaster.poll(&family).map(|_| ()),
                Ok(None) => Ok(()),
                Err(e) => Err(e),
            };
            if let Err(e) = polled {
                first.get_or_insert(e);
            }
        }
        first.map_or(Ok(()), Err)
    }
    fn reservations(&self) -> OicResult<BTreeMap<(ChainWalletId, AssetId), Amount>> {
        let native = self
            .provisioned
            .assets
            .iter()
            .filter(|a| a.asset == AssetKind::Native)
            .map(|a| (a.network_id.clone(), a.asset_id.clone()))
            .collect();
        outstanding_reservations(
            self.api.coordinator.authority().store().as_ref(),
            // API-enrolled wallets too, such as a super wallet user's.
            &self.api.wallets()?,
            &native,
        )
    }
    fn publish_operations(&self) -> OicResult<()> {
        let ids = self
            .api
            .coordinator
            .authority()
            .store()
            .read(|s| s.intents.keys().cloned().collect::<Vec<_>>())?;
        for id in ids {
            match self.api.store.get(&id) {
                Ok(record) => self.api.publish_operation(&record)?,
                Err(e) if e.code == ErrorCode::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
    fn sync_simulator(&self, durable: &Arc<chain::DurableChains>) -> OicResult<Value> {
        let sims = durable.simulators()?;
        let mut sources: Vec<Box<dyn BlockSource>> = vec![
            Box::new(EvmBlocks(sims.evm)),
            Box::new(SolanaBlocks(sims.solana)),
        ];
        sources.extend(sims.bitcoin.map(|b| Box::new(BitcoinBlocks(b)) as Box<dyn BlockSource>));
        sources.extend(sims.xrpl.map(|x| Box::new(XrplBlocks(x)) as Box<dyn BlockSource>));
        self.poll_submissions()?;
        let reservations = self.reservations()?;
        let mut checkpoints = Vec::new();
        for source in &sources {
            self.api.reconciler.sync(source.as_ref())?;
            checkpoints.push(
                self.api
                    .reconciler
                    .reconcile(source.as_ref(), &reservations)?,
            );
        }
        self.publish_operations()?;
        let p = &self.provisioned;
        // The provisioned wallets first (one per chain, in source order),
        // then API-enrolled wallets such as a super wallet user's; the
        // console finds each by `holdings.chain_wallet_id`.
        let mut listed: Vec<(usize, ChainWallet)> = p.wallets.iter().cloned().enumerate().collect();
        for w in self.api.wallets()? {
            if p.wallets.iter().all(|x| x.chain_wallet_id != w.chain_wallet_id) {
                if let Some(i) = p.wallets.iter().position(|x| x.network_id == w.network_id) {
                    listed.push((i, w));
                }
            }
        }
        let mut balances = Vec::new();
        for (i, wallet) in listed {
            let source = &sources[i];
            balances.push(json!({"chain":Chain::ALL[i].name(),"network_id":wallet.network_id,"asset_id":p.assets[i].asset_id,"head":source.head(),"wallet_balance":source.balance(&source.head(),&wallet.address,&AssetKind::Native)?,"beneficiary_balance":source.balance(&source.head(),&p.destinations[i].address,&AssetKind::Native)?,"holdings":self.api.reconciler.holdings(&wallet.chain_wallet_id,&p.assets[i].asset_id,*reservations.get(&(wallet.chain_wallet_id.clone(),p.assets[i].asset_id.clone())).unwrap_or(&Amount::ZERO))?}));
        }
        Ok(json!({"balances":balances,"checkpoints":checkpoints}))
    }
    /// One bounded scan step per live chain, then reconciliation where the
    /// index reached the chain's finalized block. A chain whose endpoint
    /// fails reports `error` instead of failing the whole status.
    fn sync_live(&self, live: &LiveState) -> OicResult<Value> {
        if let Err(e) = self.poll_submissions() {
            eprintln!("oic-local-stack: polling submissions: {e}");
        }
        let reservations = self.reservations()?;
        let p = &self.provisioned;
        // Read outside the reconciler's store lock: the assets and wallets
        // enrolled since bootstrap, for the Solana watch set and the rows.
        let export = self.api.reconciler.export()?;
        let enrolled: Vec<ChainWallet> = self.api.wallets()?.into_iter().filter(|w| p.wallets.iter().all(|x| x.chain_wallet_id != w.chain_wallet_id)).collect();
        let mut balances = Vec::new();
        let mut checkpoints = Vec::new();
        for (i, source) in live.sources.iter().enumerate() {
            let chain = testnet::CHAINS[i];
            // Before the Solana scan, tokens and wallets enrolled since the
            // last scan join its watch set.
            let scanned = if i == 1 {
                live.solana
                    .track(&export)
                    .and_then(|()| live.solana.repair(source, &self.api.reconciler, &export))
                    .and_then(|()| source.scan(&self.api.reconciler))
            } else {
                source.scan(&self.api.reconciler)
            };
            let caught_up = matches!(scanned, Ok(true));
            let error = scanned.err().map(|e| e.to_string());
            if caught_up {
                match self.api.reconciler.reconcile(source.as_ref(), &reservations) {
                    Ok(c) => checkpoints.push(json!(c)),
                    Err(e) => eprintln!("oic-local-stack: reconciling {chain}: {e}"),
                }
            }
            let head = source.head();
            for (wallet, asset) in status_rows(&p.wallets[i], &enrolled, &export.assets) {
                let reserved = *reservations.get(&(wallet.chain_wallet_id.clone(), asset.asset_id.clone())).unwrap_or(&Amount::ZERO);
                let observed = source.balance(&head, &wallet.address, &asset.asset);
                // A holdings refusal (such as RecoveryRequired for a
                // shortfall) is reported on its row; other chains go on.
                let holdings = self.api.reconciler.holdings(&wallet.chain_wallet_id, &asset.asset_id, reserved);
                balances.push(json!({
                    "chain": chain,
                    "chain_wallet_id": wallet.chain_wallet_id,
                    "network_id": wallet.network_id,
                    "asset_id": asset.asset_id,
                    "symbol": asset.symbol,
                    "decimals": asset.decimals,
                    "head": head,
                    "caught_up": caught_up,
                    "wallet_balance": observed.as_ref().ok(),
                    "holdings": holdings.as_ref().ok(),
                    // Kept apart so a scan or balance error never hides a
                    // holdings refusal such as RecoveryRequired.
                    "error": error.clone().or_else(|| observed.err().map(|e| e.to_string())),
                    "holdings_error": holdings.err().map(|e| e.to_string()),
                }));
            }
        }
        self.publish_operations()?;
        let scanned_at = oic_authorization_state::SystemClock.now();
        let value = json!({"balances":balances,"checkpoints":checkpoints,"scanned_at":scanned_at});
        *live.last.lock().map_err(|_| OicError::internal("live status lock"))? = Some(value.clone());
        Ok(value)
    }

}

/// How to list the rows `/local/v1/status` reports for one live network:
/// the provisioned wallet with every asset the reconciler knows on its
/// network, including tokens activated after bootstrap, then each wallet
/// enrolled later on that network, such as a super wallet user's, with the
/// native coin it holds. Each row is found by its `chain_wallet_id`.
///
/// Verify: `cargo test -p oic-service-local-stack --lib status_rows`
fn status_rows<'a>(provisioned: &'a ChainWallet, enrolled: &'a [ChainWallet], assets: &'a BTreeMap<AssetId, Asset>) -> Vec<(&'a ChainWallet, &'a Asset)> {
    let here: Vec<&Asset> = assets.values().filter(|a| a.network_id == provisioned.network_id).collect();
    let mut rows: Vec<_> = here.iter().map(|a| (provisioned, *a)).collect();
    for w in enrolled.iter().filter(|w| w.network_id == provisioned.network_id) {
        rows.extend(here.iter().filter(|a| a.asset == AssetKind::Native).map(|a| (w, *a)));
    }
    rows
}

/// Label every surface states: the network kind and the audit notice.
pub fn profile_label(kind: NetworkKind) -> &'static str {
    match kind {
        NetworkKind::Simulator => PROFILE,
        NetworkKind::Testnet => "TESTNET: Ethereum Sepolia, Solana devnet or Singularity, Bitcoin signet, XRPL testnet / single D1 authority",
        NetworkKind::Mainnet => "MAINNET (REAL FUNDS): enabled by reviewed sign-off / single D1 authority",
    }
}

/// Shown next to every custody flow.
pub const AUDIT_NOTICE: &str = "Not audited; never use with real funds.";

/// The chains behind an open stack.
pub(crate) enum Chains {
    /// Durable local simulators with operator controls.
    Simulator(Arc<chain::DurableChains>),
    /// Live networks over RPC; no operator controls exist.
    Live(LiveState),
}

pub(crate) struct LiveState {
    /// EVM, Solana, Bitcoin and (when provisioned) XRPL block sources, in wallet order.
    sources: Vec<Arc<live::Paced>>,
    /// The Solana source inside `sources[1]`, for [`live::SolanaWatchedBlocks::track`].
    solana: Arc<live::SolanaWatchedBlocks>,
    /// The last status the background scanner computed.
    last: std::sync::Mutex<Option<Value>>,
    /// When the newest refresh failed and why; cleared by the next success.
    failed: std::sync::Mutex<Option<(UnixSeconds, String)>>,
}

impl Chains {
    pub(crate) fn tick(&self, now: UnixSeconds) -> OicResult<()> {
        match self {
            Chains::Simulator(d) => d.tick(now),
            Chains::Live(_) => Ok(()),
        }
    }
    pub(crate) fn control(&self, control: Control, at: UnixSeconds) -> OicResult<Outcome> {
        match self {
            Chains::Simulator(d) => d.control(control, at),
            Chains::Live(_) => Err(OicError::invalid_request(
                "live networks have no simulator controls: fund the wallet from a faucet and wait for confirmations",
            )),
        }
    }
}

/// Keep a live stack's index current: every 15 seconds, one bounded scan
/// step per chain and a reconciliation, until the stack is dropped.
fn spawn_live_scanner(stack: &Arc<Stack>) {
    let weak = Arc::downgrade(stack);
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_secs(15));
        let Some(stack) = weak.upgrade() else { return };
        let result = stack.sync();
        if let Err(e) = &result {
            eprintln!("oic-local-stack: background scan: {e}");
        }
        if let Chains::Live(live) = &stack.chains {
            if let Ok(mut failed) = live.failed.lock() {
                *failed = result.err().map(|e| (oic_authorization_state::SystemClock.now(), e.to_string()));
            }
        }
    });
}

/// One signer ledger's external high-water mark, kept in the local
/// authority (RFC 0001 §6.3). [`Stack::open`] opens every signer ledger with
/// `FileLedger::open_fenced` over one of these, so a ledger file restored to
/// an older copy refuses to open with `RecoveryRequired` while the
/// authority remembers the newer sequence. The mark is only as fresh as the
/// authority's own store: restoring the whole state directory rolls both
/// back together.
struct AuthorityLedgerMark {
    authority: Arc<Authority<FileAuthorityStore>>,
    ledger_id: String,
}

impl ExternalHighWater for AuthorityLedgerMark {
    fn load(&self) -> OicResult<u64> {
        self.authority.ledger_mark(&self.ledger_id)
    }

    fn advance(&self, sequence: u64) -> OicResult<()> {
        self.authority.advance_ledger_mark(&self.ledger_id, sequence).map(|_| ())
    }
}

/// A local signer's endpoint: refuses every session while its domain
/// halted it, and carries the release fault tests inject.
struct ReleaseFault {
    inner: Arc<dyn SignerEndpoint>,
    fail: Arc<AtomicBool>,
    domain: Arc<signers::LocalSigner>,
}
impl SignerEndpoint for ReleaseFault {
    fn participant_id(&self) -> ParticipantId {
        self.inner.participant_id()
    }
    fn generation(&self) -> Epoch {
        self.inner.generation()
    }
    fn open_session(
        &self,
        e: &AuthorizationEnvelope,
        m: &SigningMaterials,
        n: UnixSeconds,
    ) -> OicResult<ProtocolStep> {
        self.domain.while_running(|| self.inner.open_session(e, m, n))
    }
    // Multi-input Bitcoin spends open one session per input.
    fn open_payload_sessions(
        &self,
        e: &AuthorizationEnvelope,
        m: &SigningMaterials,
        n: UnixSeconds,
    ) -> OicResult<Vec<(SigningSessionId, ProtocolStep)>> {
        self.inner.open_payload_sessions(e, m, n)
    }
    fn exchanges_peer_messages(&self) -> bool {
        self.inner.exchanges_peer_messages()
    }
    fn await_prepared(&self, s: &SigningSessionId) -> OicResult<()> {
        self.inner.await_prepared(s)
    }
    fn receive(&self, s: &SigningSessionId, m: &PeerMessage) -> OicResult<ProtocolStep> {
        self.inner.receive(s, m)
    }
    fn release(
        &self,
        s: &SigningSessionId,
        r: &AuthorityReceipt,
        n: UnixSeconds,
    ) -> OicResult<Vec<ProtocolStep>> {
        let output = self.domain.while_running(|| self.inner.release(s, r, n))?;
        if self.fail.swap(false, Ordering::SeqCst) {
            return Err(OicError::new(ErrorCode::AuthorityUnavailable,"DEVELOPMENT fault after durable release/share output; coordinator acknowledgement lost"));
        }
        Ok(output)
    }
    fn aggregate(
        &self,
        s: &SigningSessionId,
        shares: &[(ParticipantId, Bytes)],
    ) -> OicResult<SignatureBytes> {
        self.inner.aggregate(s, shares)
    }
    fn abort(&self, s: &SigningSessionId) -> OicResult<()> {
        self.inner.abort(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wallet(id: &str, network: &str) -> ChainWallet {
        ChainWallet {
            chain_wallet_id: ChainWalletId::unchecked(id),
            vault_id: VaultId::unchecked("operating"),
            chain_profile_id: ChainProfileId::unchecked(network),
            network_id: NetworkId::unchecked(network),
            key_id: KeyId::unchecked(id),
            key_epoch: Epoch(1),
            address: Bytes(id.as_bytes().to_vec()),
            address_display: id.into(),
            active: true,
        }
    }

    fn asset(id: &str, network: &str, asset: AssetKind) -> (AssetId, Asset) {
        let a = Asset { asset_id: AssetId::unchecked(id), network_id: NetworkId::unchecked(network), asset, decimals: 6, symbol: id.into(), behavior: AssetBehaviorProfile::Standard };
        (a.asset_id.clone(), a)
    }

    /// Codex finding on PR #83: a user wallet enrolled later and a token
    /// activated later get status rows, so the console shows their
    /// holdings; wallets and assets on other networks do not.
    #[test]
    fn status_rows_cover_wallets_and_tokens_enrolled_later() {
        let token = AssetKind::SplToken { mint: Bytes(vec![9; 32]), token_program: Bytes(vec![6; 32]) };
        let assets = BTreeMap::from([
            asset("sol", "solana", AssetKind::Native),
            asset("usdc-late", "solana", token),
            asset("eth", "sepolia", AssetKind::Native),
        ]);
        let enrolled = [wallet("user-sol", "solana"), wallet("user-eth", "sepolia")];
        let ops = wallet("ops-sol", "solana");
        let rows: Vec<(&str, &str)> = status_rows(&ops, &enrolled, &assets).into_iter().map(|(w, a)| (w.chain_wallet_id.as_str(), a.asset_id.as_str())).collect();
        assert_eq!(rows, [("ops-sol", "sol"), ("ops-sol", "usdc-late"), ("user-sol", "sol")]);
    }
}

/// A store refusal with the at-rest migration advice appended, so an
/// installation from before sealing says how to recover.
fn migration(error: OicError) -> OicError {
    if error.code == ErrorCode::RecoveryRequired && error.detail.contains("plaintext") {
        OicError::new(error.code, format!("{}. {}", error.detail, storage::MIGRATE))
    } else {
        error
    }
}

/// What [`seal_state`] sealed: the files it rewrote, and how many API
/// records it sealed.
#[derive(Debug, serde::Serialize)]
pub struct SealReport {
    /// Whether it created `storage.key`.
    pub created_key: bool,
    /// State files rewritten sealed (unchanged ones are omitted).
    pub sealed_files: Vec<String>,
    /// API records sealed in `api.sqlite`.
    pub sealed_api_records: usize,
    /// Snapshot temporaries an interrupted write left behind, removed.
    pub removed_temporaries: Vec<String>,
}

/// Whether `name` in the state directory is a snapshot temporary a write
/// never renamed into place: the authority store's `authority.json.tmp`
/// and `authority.json.hwm.tmp`, or a reconciler `operations.json` /
/// `operations.hwm` temporary, which `tempfile` names `.tmp` and six
/// alphanumeric characters. No other state-root writer uses these names.
fn snapshot_temporary(name: &str) -> bool {
    matches!(name, "authority.json.tmp" | "authority.json.hwm.tmp")
        || name.strip_prefix(".tmp").is_some_and(|rest| rest.len() == 6 && rest.bytes().all(|b| b.is_ascii_alphanumeric()))
}

/// One-shot migration of an installation provisioned before its Class C
/// stores were sealed at rest (audit 0001-19). Holds the process lock, so
/// it refuses while a server runs. Creates `storage.key` when absent, then
/// seals `provisioned.json`, `authority.json`, `operations.json`,
/// `coordinator.jsonl`, `submissions.jsonl` and every `api.sqlite` body in
/// place.
///
/// A process stopped between writing a snapshot temporary and renaming it
/// leaves that temporary, which can hold a whole plaintext snapshot. No
/// store reads it: the write was never acknowledged, the authority store
/// moves its high-water mark only after the rename, and the reconciler,
/// which writes its fence first, refuses the older snapshot with or
/// without the temporary. So it is removed first, with a directory fsync.
///
/// Crash safety: each file is replaced atomically (temporary file, fsync,
/// rename, directory fsync) and `api.sqlite` in one transaction, so a crash
/// leaves each store either plaintext or sealed. Startup refuses a mix, and
/// running this again finishes it; stores already sealed are checked
/// against the key and kept. Test:
/// `tests/money_loop.rs::existing_plaintext_install_is_migrated_once_and_holds_no_class_c_plaintext`.
pub fn seal_state(state: &Path) -> OicResult<SealReport> {
    private_directory(state)?;
    if !state.join("ready.json").is_file() || !state.join("provisioned.json").is_file() {
        return Err(io(format!("{} is not a finished installation (no ready.json or provisioned.json); nothing to seal", state.display())));
    }
    let lock = OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600).open(state.join("process.lock")).map_err(io)?;
    lock.try_lock_exclusive()
        .map_err(|_| OicError::new(ErrorCode::AuthorityUnavailable, "a local-stack process holds the state lock; stop it before sealing"))?;
    // A bootstrap retried before sealing existed left its earlier stores
    // (plaintext provisioned.json, and any stores it wrote) and handoff in
    // incomplete-bootstrap-*/. Nothing reads them and they never served, so
    // they are not migrated; the operator moves them off the state
    // directory first. One written since then holds its own storage.key
    // (set aside with the stores it seals).
    let mut legacy_archives = Vec::new();
    for entry in std::fs::read_dir(state).map_err(io)? {
        let entry = entry.map_err(io)?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("incomplete-bootstrap-") && entry.file_type().map_err(io)?.is_dir() && !entry.path().join(storage::STORAGE_KEY).exists() {
            legacy_archives.push(name);
        }
    }
    if !legacy_archives.is_empty() {
        legacy_archives.sort();
        return Err(OicError::new(
            ErrorCode::RecoveryRequired,
            format!(
                "{} holds {} without a storage.key of its own: an unfinished bootstrap set aside before at-rest sealing (or by an interrupted set-aside), whose stores and handoff files may be plaintext. It never served and nothing reads it. fix: move it out of the state directory and off any backup of it (or delete it), then run seal-state again; nothing was changed",
                state.display(),
                legacy_archives.join(", ")
            ),
        ));
    }
    let key_path = state.join(storage::STORAGE_KEY);
    let created_key = !key_path.exists();
    let key = if created_key { oic_at_rest::AtRestKey::create(&key_path)? } else { oic_at_rest::AtRestKey::load(&key_path)? };
    let mut removed_temporaries = Vec::new();
    for entry in std::fs::read_dir(state).map_err(io)? {
        let entry = entry.map_err(io)?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if snapshot_temporary(&name) && entry.file_type().map_err(io)?.is_file() {
            std::fs::remove_file(entry.path()).map_err(io)?;
            removed_temporaries.push(name);
        }
    }
    removed_temporaries.sort();
    // Before any store is sealed: the removals, and storage.key's directory
    // entry even when an earlier run that crashed created it, so no sealed
    // file can outlive its key across a power loss.
    File::open(state).and_then(|d| d.sync_all()).map_err(io)?;
    let mut sealed_files = Vec::new();
    for (name, purpose) in [
        ("provisioned.json", storage::PROVISIONED_PURPOSE),
        ("authority.json", oic_authorization_state::SEALED_SNAPSHOT_PURPOSE),
        ("operations.json", oic_service_reconciler::SEALED_OPERATIONS_SNAPSHOT_PURPOSE),
    ] {
        if oic_at_rest::seal_file_in_place(state.join(name), &key, purpose)? {
            sealed_files.push(name.to_string());
        }
    }
    for (name, purpose) in [
        ("coordinator.jsonl", oic_service_coordinator::SEALED_OPERATIONS_PURPOSE),
        ("submissions.jsonl", oic_service_broadcaster::SEALED_SUBMISSIONS_PURPOSE),
    ] {
        if oic_at_rest::seal_lines_in_place(state.join(name), &key, purpose)? {
            sealed_files.push(name.to_string());
        }
    }
    let sealed_api_records = ApiStore::seal_in_place(state.join("api.sqlite"), &key)?;
    Ok(SealReport { created_key, sealed_files, sealed_api_records, removed_temporaries })
}

/// Re-anchors the simulator's Solana scan, which keeps its whole history.
struct SimulatorMover(SolanaBlocks);

impl oic_service_api::ScanMover for SimulatorMover {
    fn genesis(&self) -> OicResult<Bytes> {
        Ok(self.0.profile().network_binding)
    }
    fn recent(&self) -> OicResult<StateReference> {
        Ok(self.0.finalized())
    }
    fn verify(&self, at: &StateReference) -> OicResult<()> {
        if self.0.finalized().height < at.height || self.0.block_hash(at.height)? != at.hash {
            return Err(OicError::stale_evidence("the new anchor is not that finalized block"));
        }
        Ok(())
    }
    fn balance(&self, at: &StateReference, address: &Bytes, asset: &AssetKind) -> OicResult<Amount> {
        self.0.balance(at, address, asset)
    }
    fn restart_at(&self, _: &StateReference, commit: &mut dyn FnMut() -> OicResult<()>) -> OicResult<()> {
        commit()
    }
}
