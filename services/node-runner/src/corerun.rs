//! The signer-core child process: holds the sealed share, never the network.
//!
//! `oic-node run --dir <signer dir>` spawns this as a separate OS process
//! (`oic-node core --dir <dir>`), so share custody and the network reactor
//! stay in different address spaces, exactly like the integration harness
//! this was promoted from. Everything comes from the provisioned files; no
//! key material is derived from constants.
//!
//! The chain key is not provisioned: the core runs with networked key
//! generation enabled (`SignerCore::with_ceremonies`, store `<dir>/keys`), and
//! `oic-node ceremony` generates it among the running signers (RFC 0003
//! §8.3). At every later start the core loads the generated key from that
//! store.
//!
//! Opt-in hardware profiles (`provision --pkcs11-*`, `--tee-measurement`):
//! when the roster requires attestation of this signer, the core checks its
//! attestation document (`files::check_attestation`) before it opens its
//! sealing key or loads any share, and exits without serving on failure.
//! With `key_protection` in `node.json`, shares are sealed and opened inside
//! the PKCS#11 token and no `sealing.key` exists. This check runs inside the
//! attested process, so it stops a misdeployed image, not a compromised host
//! that skips it; `oic-node ceremony` repeats the check from outside.

use crate::files::{self, Role};
use ed25519_dalek::SigningKey;
use oic_adapter_api::ChainAdapter;
use oic_audit::{AuditLogConfig, FileAuditLog};
use oic_authorization_state::SystemClock;
use oic_crypto_provider_frost_ed25519::FrostEd25519Provider;
use oic_domain_types::*;
use oic_membership::{roster_hash, AdminTrust, SignedRoster};
use oic_one_time_state_ledger::{FileHighWater, FileLedger};
use oic_service_signer_core::{ceremony_key_paths, ipc, CoreConfig, SignerCore};
use oic_signer::{FileGenerationStore, Signer, SignerIdentity};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Run the signer core of `dir` until the parent writes `<dir>/stop` or SIGTERM.
///
/// `halt_floor` is the issuer-held floor file `oic-node halt` maintains
/// (`<topology>/halt-floors/node-N`). Its value becomes
/// `CoreConfig::minimum_halt_sequence`, so the core refuses to start
/// (`RecoveryRequired`) when the halt file in `dir` is older than the last
/// halt or unhalt the issuer delivered. A missing or unreadable floor file
/// is an error, never a zero floor.
pub fn run(dir: &Path, halt_floor: &Path) -> OicResult<()> {
    let config = files::read_config(dir)?;
    if config.role != Role::Signer {
        return Err(OicError::invalid_request("`core` runs only in a signer directory"));
    }
    let index = config.index;
    let roster: SignedRoster = files::read_canonical(dir, "roster.bin")?;
    let (threshold, credentials): (u16, BTreeMap<CredentialId, PublicKey>) = files::read_canonical(dir, "admins.bin")?;
    let roots: files::ProvisionedRoots = files::read_canonical(dir, "roots.bin")?;
    // RFC 0001 §7.1 / A38: an unapproved or debug image never opens the sealing key.
    // The roster decides whether attestation is required; node.json pins the root.
    let verifier = files::nitro_verifier(config.tee_attestation.as_ref().and_then(|t| t.root_certificate.as_deref()))?;
    files::check_attestation(dir, &config, &roster, &files::node_id(index), &verifier, crate::wall_clock())?;
    let peer_key = SigningKey::from_bytes(&files::read_key32(dir, "peer.key")?);
    let audit_key = SigningKey::from_bytes(&files::read_key32(dir, "audit.key")?);
    let minimum_halt_sequence = crate::halt::read_floor(halt_floor)?;

    let clock = Arc::new(SystemClock);
    let provider = Arc::new(match &config.key_protection {
        Some(settings) => FrostEd25519Provider::with_key_protection(files::participant(index), Arc::new(settings.open()?), Box::new(rand::rngs::OsRng))?,
        None => FrostEd25519Provider::with_os_rng(files::participant(index), files::read_key32(dir, "sealing.key")?)?,
    });
    let witness = config.ledger_witness.clone().ok_or_else(|| {
        OicError::invalid_request("node.json names no ledger_witness: re-provision this signer (RFC 0001 §6.3 external ledger fence)")
    })?;
    let ledger = Arc::new(FileLedger::open_fenced(dir.join("ledger"), Arc::new(FileHighWater::new(witness)))?);
    let key_store = dir.join("keys");
    let adapter: Arc<dyn ChainAdapter> = Arc::new(oic_adapter_solana::SolanaAdapter);
    let signer = Arc::new(Signer::open(
        SignerIdentity {
            participant_id: files::participant(index),
            institution_id: files::institution(),
            environment_id: files::environment(),
        },
        roots.into_roots()?,
        BTreeMap::from([(adapter.manifest().adapter_id, adapter)]),
        provider.clone(),
        ledger,
        Arc::new(FileGenerationStore::new(dir.join("generation"))),
    )?);
    // The chain key a networked ceremony generated earlier, if any. A key
    // directory without its descriptor is an interrupted write: the
    // descriptor is written last, so it is ignored and the ceremony can rerun.
    let key_epoch = crate::ceremony::chain_key_epoch(&roster)?;
    let (descriptor_path, _) = ceremony_key_paths(&key_store, &files::key_id(), key_epoch);
    if descriptor_path.exists() {
        let key_dir = descriptor_path.parent().ok_or_else(|| OicError::internal("key path has no directory"))?;
        let descriptor: KeyDescriptor = files::read_canonical(key_dir, "descriptor.bin")?;
        let sealed = Bytes(files::read_private(key_dir, "share.sealed")?);
        signer.load_key(&descriptor, &sealed)?;
    }
    let audit = Arc::new(FileAuditLog::open(
        dir.join("audit"),
        Some(0),
        AuditLogConfig::new(KeyId::unchecked(format!("dev-core-audit-{index}")), audit_key, clock.clone()),
    )?);
    let core = Arc::new(SignerCore::open(
        CoreConfig {
            node_id: files::node_id(index),
            committed_roster_hash: roster_hash(&roster.body)?,
            roster,
            previous_roster: dir
                .join("roster-previous.bin")
                .exists()
                .then(|| files::read_canonical(dir, "roster-previous.bin"))
                .transpose()?,
            admins: AdminTrust { threshold, credentials },
            halt_state_path: dir.join("halt"),
            minimum_halt_sequence,
            audit,
        },
        signer,
        peer_key,
        clock,
    )?
    .with_ceremonies(provider, key_store)?);

    // Stop protocol: the parent writes `<dir>/stop`. A hard kill is also
    // safe: the one-time-state ledger is durable before any share-revealing
    // step (the A11 crash tests), so clean shutdown is a courtesy, not a
    // safety requirement.
    let socket = dir.join("core.sock");
    let _ = std::fs::remove_file(&socket);
    let server = ipc::Server::bind(&socket, core)?;
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let stop_path = dir.join("stop");
    let watcher = std::thread::spawn(move || {
        // Also end when serve() already returned (its error path sets the flag).
        while !stop_path.exists() && !flag.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(50));
        }
        flag.store(true, Ordering::Release);
    });
    files::write_secret(&dir.join("ready"), &std::process::id().to_be_bytes())?;
    let result = server.serve(&stop);
    stop.store(true, Ordering::Release);
    let _ = watcher.join();
    result
}
