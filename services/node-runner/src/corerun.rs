//! The signer-core child process: holds the sealed share, never the network.
//!
//! `oic-node run --dir <signer dir>` spawns this as a separate OS process
//! (`oic-node core --dir <dir>`), so share custody and the network reactor
//! stay in different address spaces, exactly like the integration harness
//! this was promoted from. Everything comes from the provisioned files; no
//! key material is derived from constants.
//!
//! Solana topologies (the default): the chain key is not provisioned; the
//! core runs with networked key ceremonies enabled
//! (`SignerCore::with_ceremonies`, store `<dir>/keys`), `oic-node ceremony`
//! generates it among the running signers (RFC 0003 §8.3), and
//! `oic-node refresh` / `oic-node repair` refresh or repair its shares. EVM
//! topologies (`provision --chain evm`): `provision` stored a cggmp24 share
//! in the same store, and the core runs the cggmp24 refresh and repair
//! ceremonies (`SignerCore::with_ecdsa_ceremonies`), generating fresh
//! Paillier primes for each. At every start the core loads the newest key
//! epoch in its store. Both providers keep each key's retired-epoch floor
//! durably beside the ledger witness (`<witness>.epochs/`, outside this
//! directory), so a share restored from before a refresh never loads again.
//! Not audited; never use with real funds.
//!
//! Opt-in hardware profiles (`provision --pkcs11-*`, `--tee-measurement`):
//! when the roster requires attestation of this signer, the core checks its
//! attestation document (`files::check_attestation`) before it opens its
//! sealing key or loads any share, and exits without serving on failure.
//! With `key_protection` in `node.json`, shares are sealed and opened inside
//! the PKCS#11 token and no `sealing.key` exists. This check runs inside the
//! attested process, so it stops a misdeployed image, not a compromised host
//! that skips it; `oic-node ceremony` repeats the check from outside.
//!
//! Super wallet users (not audited; never use with real funds): the core
//! reloads its sealed per-user state (`<dir>/user-state`) at start, loads the
//! chain key and then every user registered under it
//! (`oic-node register-user`) before the ceremony store is scanned, and
//! serves user-key sessions through `SessionControl::OpenUser`.
//!
//! Verify: `cargo test -p oic-service-node-runner users`

use crate::files::{self, Role};
use ed25519_dalek::SigningKey;
use oic_adapter_api::ChainAdapter;
use oic_audit::{AuditLogConfig, FileAuditLog};
use oic_authorization_state::SystemClock;
use oic_crypto_provider::UserKeyId;
use oic_crypto_provider_cggmp24_secp256k1::{Cggmp24Secp256k1Provider, Primes};
use oic_crypto_provider_frost_ed25519::FrostEd25519Provider;
use oic_domain_types::*;
use oic_membership::{roster_hash, AdminTrust, SignedRoster};
use oic_one_time_state_ledger::{FileHighWater, FileKeyEpochFloor, FileLedger, KeyEpochFloor};
use oic_service_signer_core::{ceremony_key_paths, ipc, staged_key_dir, CoreConfig, SignerCore};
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
    let (core, _, _) = open(dir, halt_floor)?;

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

/// Open the signer core of `dir` without serving it: everything [`run`]
/// does before it binds `core.sock`. Returns the core, its signer and, in a
/// Solana topology, its FROST provider (`None` in an EVM topology).
pub(crate) fn open(dir: &Path, halt_floor: &Path) -> OicResult<(Arc<SignerCore>, Arc<Signer>, Option<Arc<FrostEd25519Provider>>)> {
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
    let (frost, ecdsa): (Option<Arc<FrostEd25519Provider>>, Option<Arc<Cggmp24Secp256k1Provider>>) = match config.chain {
        files::Chain::Solana => (Some(Arc::new(provider(dir, &config, &roster)?)), None),
        files::Chain::Evm => (None, Some(Arc::new(ecdsa_provider(dir, &config, &roster)?))),
    };
    let crypto: Arc<dyn oic_crypto_provider::CryptoProvider> = match (&frost, &ecdsa) {
        (Some(p), _) => p.clone(),
        (_, Some(p)) => p.clone(),
        _ => return Err(OicError::internal("no provider for this chain")),
    };
    let witness = config.ledger_witness.clone().ok_or_else(|| {
        OicError::invalid_request("node.json names no ledger_witness: re-provision this signer (RFC 0001 §6.3 external ledger fence)")
    })?;
    let ledger = Arc::new(FileLedger::open_fenced(dir.join("ledger"), Arc::new(FileHighWater::new(witness)))?);
    let key_store = dir.join("keys");
    let adapter: Arc<dyn ChainAdapter> = match config.chain {
        files::Chain::Solana => Arc::new(oic_adapter_solana::SolanaAdapter),
        files::Chain::Evm => Arc::new(oic_adapter_evm::EvmAdapter),
    };
    let signer = Arc::new(Signer::open(
        SignerIdentity {
            participant_id: files::participant(index),
            institution_id: files::institution(),
            environment_id: files::environment(),
        },
        roots.into_roots()?,
        BTreeMap::from([(adapter.manifest().adapter_id, adapter)]),
        crypto,
        ledger,
        Arc::new(FileGenerationStore::new(dir.join("generation"))),
    )?);
    // The chain key a networked ceremony generated earlier, if any, then
    // every super wallet user registered under it (`oic-node register-user`),
    // all before the ceremony store is scanned.
    // A core that installed a refreshed share (raising the durable floor)
    // but stopped before publishing it holds the retired epoch published (or
    // none, for a repair target) and the new one staged at the floor: it resumes that one once the core is
    // open instead of loading the retired share, which the floor refuses.
    let stored = stored_chain_key(dir, &roster)?;
    let floor = epoch_floor(&config)?.load(&files::key_id())?;
    // A cggmp24 repair target that stopped the same way has no published key
    // at all (a FROST resume needs a loaded key, so it starts without one).
    let behind = |f: Epoch| match &stored {
        Some((d, _)) => d.key_epoch < f,
        None => ecdsa.is_some(),
    };
    let resume = Some(floor).filter(|f| behind(*f) && staged_key_dir(&key_store, &files::key_id(), *f).exists());
    if let Some((descriptor, sealed)) = stored.filter(|_| resume.is_none()) {
        signer.load_key(&descriptor, &sealed)?;
        for root in frost.iter().flat_map(|p| p.registered_users(&descriptor.key_id)) {
            signer.load_user_key(&descriptor.key_id, &UserKeyId::new(root, SchemeId::Ed25519Pure))?;
        }
    }
    let audit = Arc::new(FileAuditLog::open(
        dir.join("audit"),
        Some(0),
        AuditLogConfig::new(KeyId::unchecked(format!("dev-core-audit-{index}")), audit_key, clock.clone()),
    )?);
    let core = SignerCore::open(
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
        signer.clone(),
        peer_key,
        clock,
    )?;
    let core = match (&frost, ecdsa) {
        (Some(p), _) => core.with_ceremonies(p.clone(), key_store)?,
        // Each refresh or repair takes a fresh set of Paillier primes from a
        // background pool, never generating them under the core's lock.
        (_, Some(p)) => core.with_ecdsa_ceremonies(p, key_store, prime_pool())?,
        _ => return Err(OicError::internal("no provider for this chain")),
    };
    if let Some(epoch) = resume {
        let descriptor = core.resume_refresh(&files::key_id(), epoch)?;
        eprintln!("oic-node: resumed the share of {} staged at epoch {}", descriptor.key_id, epoch.0);
    }
    Ok((Arc::new(core), signer, frost))
}

/// A prime source backed by one background thread that keeps the next set
/// of safe primes ready: it starts generating when the core opens (about a
/// minute) and again after each set is taken. Until a set is ready the
/// source answers `None`, so a ceremony waits instead of blocking the core.
/// Each set is handed out once.
fn prime_pool() -> oic_service_signer_core::PrimeSource {
    let slot: Arc<std::sync::Mutex<Option<Primes>>> = Arc::new(std::sync::Mutex::new(None));
    let (wake, woken) = std::sync::mpsc::sync_channel::<()>(1);
    let filler = slot.clone();
    std::thread::spawn(move || loop {
        let primes = Primes::generate(&mut rand::rngs::OsRng);
        *filler.lock().unwrap_or_else(|e| e.into_inner()) = Some(primes);
        // Sleep until a set is taken; exit with the core.
        if woken.recv().is_err() {
            return;
        }
    });
    Arc::new(move || {
        let taken = slot.lock().unwrap_or_else(|e| e.into_inner()).take();
        if taken.is_some() {
            let _ = wake.try_send(());
        }
        Ok(taken)
    })
}

/// The durable retired-epoch floor of this signer's keys: one file per key
/// under `<witness>.epochs/`, beside the ledger witness and outside the node
/// directory, so restoring the directory cannot lower it.
fn epoch_floor(config: &files::NodeConfig) -> OicResult<Arc<FileKeyEpochFloor>> {
    let witness = config.ledger_witness.as_ref().ok_or_else(|| {
        OicError::invalid_request("node.json names no ledger_witness: re-provision this signer (RFC 0001 §6.3 external ledger fence)")
    })?;
    Ok(Arc::new(FileKeyEpochFloor::new(witness.with_extension("epochs"))))
}

/// This signer's cggmp24 provider (EVM topologies; not audited, never use
/// with real funds): the share-sealing key from the token or `sealing.key`,
/// the durable epoch floor, and the identity key that signs its round
/// messages, which is this signer's `peer.key`; each peer's identity is the
/// participant key the roster lists for it.
pub(crate) fn ecdsa_provider(dir: &Path, config: &files::NodeConfig, roster: &SignedRoster) -> OicResult<Cggmp24Secp256k1Provider> {
    let me = files::participant(config.index);
    let scheme = SchemeId::EcdsaSecp256k1Keccak256Prehashed;
    let provider = match &config.key_protection {
        Some(settings) => Cggmp24Secp256k1Provider::for_scheme_with_key_protection(scheme, me.clone(), Arc::new(settings.open()?), Box::new(rand::rngs::OsRng))?,
        None => Cggmp24Secp256k1Provider::for_scheme(scheme, me.clone(), files::read_key32(dir, "sealing.key")?, Box::new(rand::rngs::OsRng))?,
    }
    .with_epoch_floor(epoch_floor(config)?);
    provider.set_identity_key(files::read_key32(dir, "peer.key")?);
    for (participant, key) in peer_identities(roster, &me)? {
        provider.set_peer_identity(&participant, key)?;
    }
    Ok(provider)
}

/// Every other participant's roster participant key.
fn peer_identities(roster: &SignedRoster, me: &ParticipantId) -> OicResult<Vec<(ParticipantId, [u8; 32])>> {
    let mut out = Vec::new();
    for node in &roster.body.nodes {
        for (participant, key) in &node.participant_keys {
            if participant != me {
                let bytes: [u8; 32] = key.bytes.as_slice().try_into().map_err(|_| OicError::invalid_request("roster participant key is not 32 bytes"))?;
                out.push((participant.clone(), bytes));
            }
        }
    }
    Ok(out)
}

/// This signer's FROST provider, ready for super wallet users (not audited;
/// never use with real funds): the share-sealing key from the token or
/// `sealing.key`; per-user state sealed at rest in `<dir>/user-state` under
/// the node's at-rest key (`files::at_rest_key`: the token key, else
/// `storage.key`) and fenced by a high-water mark kept beside the ledger
/// witness, outside this directory (`<witness>.user-state.hwm`); and the
/// co-sign identity key. The identity key is this signer's `peer.key`, and
/// each peer's identity is the participant key the roster lists for it, so
/// no new key is provisioned and co-sign records verify against the roster.
///
/// Verify: `cargo test -p oic-service-node-runner users`
pub(crate) fn provider(dir: &Path, config: &files::NodeConfig, roster: &SignedRoster) -> OicResult<FrostEd25519Provider> {
    let me = files::participant(config.index);
    let provider = match &config.key_protection {
        Some(settings) => FrostEd25519Provider::with_key_protection(me.clone(), Arc::new(settings.open()?), Box::new(rand::rngs::OsRng))?,
        None => FrostEd25519Provider::with_os_rng(me.clone(), files::read_key32(dir, "sealing.key")?)?,
    };
    let witness = config.ledger_witness.as_ref().ok_or_else(|| {
        OicError::invalid_request("node.json names no ledger_witness: re-provision this signer (RFC 0001 §6.3 external ledger fence)")
    })?;
    let at_rest = files::at_rest_key(dir, config).map_err(|e| {
        OicError::new(e.code, format!("per-user state key: {}; re-provision this signer (it predates super wallet users)", e.detail))
    })?;
    let provider = provider
        .with_user_state(dir.join("user-state"), at_rest, Arc::new(FileHighWater::new(witness.with_extension("user-state.hwm"))))?
        .with_epoch_floor(epoch_floor(config)?);
    provider.set_identity_key(files::read_key32(dir, "peer.key")?);
    for (participant, key) in peer_identities(roster, &me)? {
        provider.set_peer_identity(&participant, key)?;
    }
    Ok(provider)
}

/// The chain key stored under `<dir>/keys` at the newest epoch the roster
/// lists a committee for, with this signer's sealed share, or `None` before
/// the key exists. A ceremony erases the epoch it replaced, so at most one
/// epoch is normally present. A key directory without its descriptor is an
/// interrupted write: the descriptor is written last, so it is ignored and
/// the ceremony can rerun.
pub(crate) fn stored_chain_key(dir: &Path, roster: &SignedRoster) -> OicResult<Option<(KeyDescriptor, Bytes)>> {
    let mut epochs = crate::ceremony::chain_key_epochs(roster);
    epochs.sort();
    for key_epoch in epochs.into_iter().rev() {
        let (descriptor_path, _) = ceremony_key_paths(&dir.join("keys"), &files::key_id(), key_epoch);
        if !descriptor_path.exists() {
            continue;
        }
        let key_dir = descriptor_path.parent().ok_or_else(|| OicError::internal("key path has no directory"))?;
        let descriptor: KeyDescriptor = files::read_canonical(key_dir, "descriptor.bin")?;
        let sealed = Bytes(files::read_private(key_dir, "share.sealed")?);
        return Ok(Some((descriptor, sealed)));
    }
    Ok(None)
}
