//! DEVELOPMENT ONLY per-role node runner for the D1 reference topology.
//!
//! `provision` writes one directory per node; `run` starts exactly one role
//! from such a directory as its own OS process (a signer additionally spawns
//! the share-holding core as a separate child process; the authority
//! publishes its signed checkpoints to the witness, which retains the newest
//! one for the authority's next open, RFC 0003 §6.2); `check` runs on the
//! gateway and exits 0 once every signer answers a read-only probe and the
//! authority link converges. The transport always uses the production
//! profile: Commonware's recommended cooldowns, per-IP handshake quotas and
//! registered-address checks. What stays development-grade is provisioning —
//! one machine generates every secret, so these are not independent domains
//! (RFC 0002 §9) — and the chain, which remains the development simulator.
//! Not audited; never use it with real funds.
//!
//! How to use it (the binary is `oic-node`):
//!
//! 1. `oic-node provision --out <dir> --address <six addresses>` writes
//!    `node-0` to `node-5` (three signers, gateway, authority, witness).
//! 2. Start each node with `oic-node run --dir <dir>/node-N` plus its
//!    role's required flag (`--halt-floor` for signers,
//!    `--witness-checkpoint` for the authority, `--retained` for the
//!    witness); `oic-node run --check` on the gateway exits 0 once the
//!    topology converges.
//! 3. Run `oic-node ceremony --base <dir>` once to generate the chain key
//!    (`provision --chain evm` or `--chain bitcoin` instead generates a
//!    cggmp24 key while provisioning; `--chain xrpl` keeps the ceremony). `oic-node refresh --base <dir>` refreshes its shares and
//!    `oic-node repair --base <dir> --target N` rebuilds signer N's lost
//!    share; both run as signer-core ceremonies for either chain (not
//!    audited; never use with real funds).
//!    To add a super wallet user, stop the signers and run
//!    `oic-node register-user --base <dir> --registration <file>` (see
//!    `users.rs`; not audited, never use with real funds).
//! 4. `halt` stops or resumes one signer; after a signer restart,
//!    `readmit --base <dir>` stages the next roster epoch and the fleet
//!    restarts onto it.
//!
//! `oic-node --help` lists the exact flags.
//! `tests/topology.rs::provisioned_topology_converges_across_real_processes`
//! runs the whole sequence across real processes. A misconfigured directory
//! (not `development_only`, group/other-readable secrets, a missing required
//! flag) is refused before the node starts.

mod ceremony;
mod corerun;
mod files;
mod halt;
mod provision;
mod readmit;
mod users;

use clap::{Parser, Subcommand};
use commonware_runtime::{Runner as _, Supervisor as _, tokio as cruntime};
use ed25519_dalek::SigningKey;
use files::Role;
use oic_authorization_state::{Authority, AuthorityConfig, AuthorityStore as _, Clock, FileAuthorityStore, SignedCheckpoint, SystemClock};
use oic_domain_types::*;
use oic_membership::{roster_hash, AdminTrust, SignedRoster};
use oic_node::{Config, Transport};
use oic_peer_wire::{AuthorityRequest, FrameKind, PeerFrameV1, SessionControl, MAX_BODY_LEN};
use oic_service_authority_rpc::AuthorityRpcServer;
use oic_service_signer_core::ipc;
use oic_service_signer_net::witness::{follow_witness, publish_checkpoints, WitnessProgress};
use oic_service_signer_net::{AuthorityHandler, Bridge};
use oic_service_witness::{JournalFloor, ServiceKey, Witness, WitnessTrust};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command as ProcessCommand, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::oneshot;

#[derive(Parser)]
#[command(name = "oic-node", about = "DEVELOPMENT ONLY: run one node of the D1 reference topology from a provisioned directory", version)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// DEVELOPMENT ONLY: write every node directory of the reference
    /// topology. One machine generates all secrets; label it accordingly.
    Provision {
        /// Output directory; one `node-N` subdirectory per node is created.
        #[arg(long)]
        out: PathBuf,
        /// Exactly six listen addresses, node 0 through 5
        /// (signer, signer, signer, gateway, authority, witness).
        #[arg(long, num_args = 6, required = true)]
        address: Vec<std::net::SocketAddr>,
        /// Opt-in: the PKCS#11 module of an initialized token to keep every
        /// sealing key in (signers' share sealing, the authority's and the
        /// gateway's at-rest keys), such as /usr/lib/softhsm/libsofthsm2.so.
        /// Needs --pkcs11-token and --pkcs11-pin-file.
        #[arg(long, requires_all = ["pkcs11_token", "pkcs11_pin_file"])]
        pkcs11_module: Option<PathBuf>,
        /// The token's label.
        #[arg(long, requires = "pkcs11_module")]
        pkcs11_token: Option<String>,
        /// A mode-0600 file holding the token's user PIN.
        #[arg(long, requires = "pkcs11_module")]
        pkcs11_pin_file: Option<PathBuf>,
        /// Opt-in: require every signer to present an AWS Nitro Enclaves
        /// attestation of this approved enclave measurement (hex, from
        /// `oic-node tee-measurement`). Each signer reads its document from
        /// `<node dir>/tee/attestation.cbor`.
        #[arg(long)]
        tee_measurement: Option<String>,
        /// The root certificate (DER or PEM) signer cores pin for attestation;
        /// default: the AWS Nitro Enclaves Root-G1 certificate.
        #[arg(long, requires = "tee_measurement")]
        tee_root_certificate: Option<PathBuf>,
        /// The oldest attestation document a signer core accepts, in seconds.
        #[arg(long, default_value_t = 600, requires = "tee_measurement")]
        tee_max_age: u64,
        /// The chain the signers hold a key for: `solana` or `xrpl` (FROST
        /// Ed25519, generated later by `oic-node ceremony`), or `evm` or
        /// `bitcoin` (cggmp24 threshold ECDSA for Keccak-256 or BIP-143
        /// P2WPKH digests, generated now on this machine; generating each
        /// signer's Paillier primes takes about a minute). Not audited;
        /// never use with real funds.
        #[arg(long, value_enum, default_value_t = files::Chain::Solana)]
        chain: files::Chain,
    },
    /// Print the approved build hash of an AWS Nitro enclave image from its
    /// PCR0, PCR1 and PCR2 (hex, as `nitro-cli describe-eif` prints them),
    /// for `provision --tee-measurement` or a roster's approved builds.
    TeeMeasurement {
        #[arg(long)]
        pcr0: String,
        #[arg(long)]
        pcr1: String,
        #[arg(long)]
        pcr2: String,
    },
    /// Print the 32-byte `user_data` (hex) a node's attestation document
    /// must carry: the binding of the node, its transport key and its signer
    /// instance generation in the node's current roster. The enclave passes
    /// it to the Nitro Secure Module when it requests its document.
    AttestationBinding {
        #[arg(long)]
        dir: PathBuf,
    },
    /// Run one node from its provisioned directory until SIGTERM/SIGINT.
    Run {
        #[arg(long)]
        dir: PathBuf,
        /// Gateway only: exit 0 once the topology converges, instead of serving.
        #[arg(long)]
        check: bool,
        /// Budget for --check, in seconds. Production-profile cold starts
        /// legitimately take up to a connection-cooldown cycle.
        #[arg(long, default_value_t = 300)]
        check_budget: u64,
        /// Minimum signers that must answer the probe for --check to pass.
        /// Below the full roster this is a degraded-quorum check: it proves
        /// the surviving nodes still serve after a signer loss.
        #[arg(long, default_value_t = provision::SIGNERS)]
        check_require: usize,
        /// Serve the operator node API (RFC 0003 §13.2: health, metrics,
        /// roster, sessions, halt, audit export, gateway intake) on this
        /// address, authenticated by the bearer token in `operator.token`.
        /// Bind it to an operator network, never the P2P address.
        #[arg(long)]
        operator_listen: Option<std::net::SocketAddr>,
        /// Signers only, and required for them: the halt floor file the halt
        /// issuer keeps outside this node directory
        /// (`<topology>/halt-floors/node-N` for a provisioned topology). The
        /// core refuses to start when its halt file is below that floor.
        #[arg(long)]
        halt_floor: Option<PathBuf>,
        /// Authority only, and required for it: the newest authority
        /// checkpoint the witness retained
        /// (`<topology>/witness-retained/authority-checkpoint`). The authority
        /// refuses to open (`RecoveryRequired`) a store older than it.
        #[arg(long)]
        witness_checkpoint: Option<PathBuf>,
        /// Witness only, and required for it: the directory where the witness
        /// keeps its journal floor and the newest authority checkpoint,
        /// outside its node directory (`<topology>/witness-retained`).
        #[arg(long)]
        retained: Option<PathBuf>,
    },
    /// DEVELOPMENT ONLY: halt (or with --unhalt, resume) one running signer.
    /// Signs with the administrator of that signer's trust domain, delivers
    /// the command to its core, and raises `<base>/halt-floors/node-N`.
    Halt {
        /// The topology directory `provision --out` created.
        #[arg(long)]
        base: PathBuf,
        /// Signer index (0 to 2).
        #[arg(long)]
        node: usize,
        /// Resume signing instead of halting.
        #[arg(long)]
        unhalt: bool,
    },
    /// DEVELOPMENT ONLY: stage the next roster epoch so stopped signers can
    /// rejoin. Pins each signer's next instance generation, signs the update
    /// with two of the three provisioned admin keys, and writes it to every
    /// node directory; restart each node onto it afterwards.
    Readmit {
        /// The topology directory `provision --out` created.
        #[arg(long)]
        base: PathBuf,
    },
    /// DEVELOPMENT ONLY: generate the chain key among the running signers
    /// over `mpc.ceremony` (RFC 0003 §8.3) and enroll it. Run once after the
    /// topology first converges; signers load the key at every later start.
    Ceremony {
        /// The topology directory `provision --out` created.
        #[arg(long)]
        base: PathBuf,
        /// Seconds to wait for every signer to complete.
        #[arg(long, default_value_t = 300)]
        budget: u64,
        /// The root certificate (DER or PEM) this ceremony pins to check the
        /// attestation of every signer the roster requires it of, before any
        /// share is generated. Default: the AWS Nitro Enclaves Root-G1 certificate.
        #[arg(long)]
        tee_root_certificate: Option<PathBuf>,
    },
    /// DEVELOPMENT ONLY (not audited; never use with real funds): refresh
    /// the chain key's shares among the running signers (RFC 0001 §6.1): a
    /// new share each at the next key epoch, same key and address, old
    /// shares erased and refused from then on. Enrolls the new descriptor.
    Refresh {
        /// The topology directory `provision --out` created.
        #[arg(long)]
        base: PathBuf,
        /// Seconds to wait for every signer to complete.
        #[arg(long, default_value_t = 600)]
        budget: u64,
    },
    /// DEVELOPMENT ONLY (not audited; never use with real funds): repair a
    /// lost share (RFC 0001 §7.4). The target signer runs without its share
    /// (after `readmit` approved its new instance); the other two signers
    /// help it rebuild a share of the same key. Enrolls the result.
    Repair {
        /// The topology directory `provision --out` created.
        #[arg(long)]
        base: PathBuf,
        /// Index (0 to 2) of the signer whose share was lost.
        #[arg(long)]
        target: usize,
        /// Seconds to wait for every signer to complete.
        #[arg(long, default_value_t = 600)]
        budget: u64,
    },
    /// DEVELOPMENT ONLY (not audited; never use with real funds): register a
    /// super wallet user with every stopped signer after the ceremony, and
    /// enroll its user key. Prints the signers' common user view as JSON.
    RegisterUser {
        /// The topology directory `provision --out` created.
        #[arg(long)]
        base: PathBuf,
        /// JSON `UserRegistration` (`root_id`, `user_point`, `proof`) from
        /// `UserShareKey::register`.
        #[arg(long)]
        registration: PathBuf,
    },
    /// Internal: the signer-core child entrypoint. Spawned by `run`.
    #[command(hide = true)]
    Core {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        halt_floor: PathBuf,
    },
}

fn main() -> std::process::ExitCode {
    // Transport diagnostics land on stderr; RUST_LOG picks the level. The
    // handshake-failure counter has its own filter, so it counts whatever
    // level is printed (RFC 0003 §9).
    use tracing_subscriber::{Layer as _, layer::SubscriberExt as _, util::SubscriberInitExt as _};
    tracing_subscriber::registry()
        .with(oic_node::handshake_failure_layer())
        .with(tracing_subscriber::fmt::layer().with_writer(std::io::stderr).with_filter(tracing_subscriber::EnvFilter::from_default_env()))
        .init();
    let result = match Cli::parse().command {
        Cmd::Provision { out, address, pkcs11_module, pkcs11_token, pkcs11_pin_file, tee_measurement, tee_root_certificate, tee_max_age, chain } => (|| {
            let pkcs11 = match (pkcs11_module, pkcs11_token, pkcs11_pin_file) {
                (Some(module), Some(token_label), Some(pin_file)) => Some(provision::Pkcs11Provision { module, token_label, pin_file }),
                _ => None,
            };
            let tee = match tee_measurement {
                Some(hex) => Some(provision::TeeProvision {
                    measurement: Hash32::from_hex(&hex).ok_or_else(|| OicError::invalid_request("--tee-measurement must be 32 bytes of hex"))?,
                    root_certificate: tee_root_certificate,
                    max_age_seconds: tee_max_age,
                }),
                None => None,
            };
            provision::provision(&out, &address, wall_clock(), &provision::ProvisionOptions { pkcs11, tee, chain })
        })(),
        Cmd::TeeMeasurement { pcr0, pcr1, pcr2 } => (|| {
            let pcr = |h: &str| hex::decode(h).map_err(|_| OicError::invalid_request("PCRs are hex"));
            let hash = oic_tee_attestation::nitro::nitro_measurement(&pcr(&pcr0)?, &pcr(&pcr1)?, &pcr(&pcr2)?)?;
            println!("{}", hash.to_hex());
            Ok(())
        })(),
        Cmd::AttestationBinding { dir } => (|| {
            let config = files::read_config(&dir)?;
            let roster: SignedRoster = files::read_canonical(&dir, "roster.bin")?;
            let binding = oic_tee_attestation::AttestationBinding::for_node(&roster, &files::node_id(config.index))?;
            println!("{}", binding.hash()?.to_hex());
            Ok(())
        })(),
        Cmd::Run { dir, check, check_budget, check_require, operator_listen, halt_floor, witness_checkpoint, retained } => run(
            &dir,
            check,
            Duration::from_secs(check_budget),
            check_require,
            operator_listen,
            RoleFiles { halt_floor: halt_floor.as_deref(), witness_checkpoint: witness_checkpoint.as_deref(), retained: retained.as_deref() },
        ),
        Cmd::Halt { base, node, unhalt } => halt::issue(&base, node, !unhalt, wall_clock()),
        Cmd::Readmit { base } => readmit::readmit(&base, wall_clock()),
        Cmd::Ceremony { base, budget, tee_root_certificate } => files::nitro_verifier(tee_root_certificate.as_deref())
            .and_then(|verifier| ceremony::generate(&base, wall_clock(), Duration::from_secs(budget), &verifier).map(|_| ())),
        Cmd::Refresh { base, budget } => ceremony::refresh_or_repair(&base, None, wall_clock(), Duration::from_secs(budget)).map(|_| ()),
        Cmd::Repair { base, target, budget } => ceremony::refresh_or_repair(&base, Some(target), wall_clock(), Duration::from_secs(budget)).map(|_| ()),
        Cmd::RegisterUser { base, registration } => (|| {
            let bytes = std::fs::read(&registration).map_err(|e| OicError::invalid_request(format!("registration file: {e}")))?;
            let registration = serde_json::from_slice(&bytes).map_err(|e| OicError::invalid_request(format!("registration JSON: {e}")))?;
            let view = users::register(&base, &registration)?;
            println!("{}", serde_json::to_string_pretty(&view).map_err(|e| OicError::internal(e.to_string()))?);
            Ok(())
        })(),
        Cmd::Core { dir, halt_floor } => corerun::run(&dir, &halt_floor),
    };
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("oic-node: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn wall_clock() -> UnixSeconds {
    UnixSeconds(SystemTime::now().duration_since(UNIX_EPOCH).expect("time went backwards").as_secs())
}

/// Files kept outside a node directory that one role requires.
struct RoleFiles<'a> {
    halt_floor: Option<&'a Path>,
    witness_checkpoint: Option<&'a Path>,
    retained: Option<&'a Path>,
}

fn run(
    dir: &Path,
    check: bool,
    check_budget: Duration,
    check_require: usize,
    operator_listen: Option<std::net::SocketAddr>,
    outside: RoleFiles<'_>,
) -> OicResult<()> {
    let config = files::read_config(dir)?;
    if check && (config.role != Role::Gateway || config.index != provision::GATEWAY) {
        return Err(OicError::invalid_request("--check runs on the gateway node"));
    }
    let roster: SignedRoster = files::read_canonical(dir, "roster.bin")?;
    // A staged roster update (the readmit ceremony) leaves the prior epoch
    // beside the current one; the transition is validated against it.
    let previous: Option<SignedRoster> = dir
        .join("roster-previous.bin")
        .exists()
        .then(|| files::read_canonical(dir, "roster-previous.bin"))
        .transpose()?;
    let (threshold, credentials): (u16, BTreeMap<CredentialId, PublicKey>) = files::read_canonical(dir, "admins.bin")?;
    let admins = AdminTrust { threshold, credentials };
    let transport_key = SigningKey::from_bytes(&files::read_key32(dir, "transport.key")?);
    let hash = roster_hash(&roster.body)?;
    let genesis = match &previous {
        Some(p) if p.body.roster_epoch == 0 => roster_hash(&p.body)?,
        Some(p) => p.body.genesis_hash,
        None => hash,
    };
    let node_id = files::node_id(config.index);

    // The signer's share-holding core runs as a separate OS process before
    // any network reactor starts in this one.
    let core = match config.role {
        Role::Signer => {
            let floor = outside.halt_floor.ok_or_else(|| {
                OicError::invalid_request("a signer needs --halt-floor <file>: the halt issuer's floor, e.g. <topology>/halt-floors/node-N")
            })?;
            Some(spawn_core(dir, floor)?)
        }
        _ => None,
    };
    let core_client = core.as_ref().map(|c| ipc::Client::new(c.socket.clone()));

    // Authority state outlives restarts through its durable store, opened
    // against the witness's retained checkpoint so a rolled-back store is
    // refused (RFC 0003 §6.2).
    let authority = match config.role {
        Role::Authority => {
            let path = outside.witness_checkpoint.ok_or_else(|| {
                OicError::invalid_request("the authority needs --witness-checkpoint <file>, e.g. <topology>/witness-retained/authority-checkpoint")
            })?;
            let checkpoint: SignedCheckpoint = read_outside(path)?;
            let key = SigningKey::from_bytes(&files::read_key32(dir, "authority.key")?);
            let storage_key = files::at_rest_key(dir, &config)?;
            Some(open_authority(&dir.join("authority.json"), Some(&checkpoint), &admins, key, storage_key)?)
        }
        _ => None,
    };
    let authority_handler: Option<AuthorityHandler> = authority.as_ref().map(|a| authority_handler(a.clone(), &roster, &node_id));
    let witness = match config.role {
        Role::Witness => {
            let retained = outside.retained.ok_or_else(|| {
                OicError::invalid_request("the witness needs --retained <dir>, e.g. <topology>/witness-retained")
            })?;
            Some((witness_trust(dir, &roster, &admins, wall_clock())?, read_outside::<JournalFloor>(&retained.join("floor"))?, retained.to_path_buf()))
        }
        _ => None,
    };

    // Hello advertises the generation and build the signer-core measured;
    // nodes without a core advertise their roster entry.
    let (generation, build_hash) = match &core_client {
        Some(core) => {
            let status = core.status()?;
            (status.generation, status.build_hash)
        }
        None => oic_node::unmeasured_identity(&roster, &node_id).ok_or_else(|| OicError::new(ErrorCode::PeerNotAdmitted, "node is not in its roster"))?,
    };
    // The network process keeps its own signed journal (peer blocks, roster
    // applied), under a key distinct from the signer-core audit key.
    let operator_core = core_client.clone();
    let journal: Arc<dyn oic_audit::AuditLog> = Arc::new(oic_audit::FileAuditLog::open(
        dir.join("net-audit"),
        Some(0),
        oic_audit::AuditLogConfig::new(
            KeyId::unchecked(format!("dev-net-audit-{}", config.index)),
            SigningKey::from_bytes(&files::read_key32(dir, "net-audit.key")?),
            Arc::new(SystemClock),
        ),
    )?);
    // A gateway's sealed content store: the bridge serves signing materials
    // from it by hash and the operator API takes intake into it.
    let content = match config.role {
        Role::Gateway => Some(Arc::new(oic_service_signer_net::content::ContentStore::open(
            dir.join("content"),
            files::at_rest_key(dir, &config)?,
            roster.clone(),
            node_id.clone(),
            journal.clone(),
        )?)),
        _ => None,
    };
    let operator_admins = admins.clone();
    let runtime_dir = dir.join("runtime");
    let cfg = cruntime::Config::default().with_storage_directory(&runtime_dir);
    let role = config.role;
    let dir = dir.to_path_buf();
    cruntime::Runner::new(cfg).start(move |context| async move {
        let transport = Transport::start(
            context.child("node"),
            Config {
                roster: roster.clone(),
                admins,
                previous: previous.clone(),
                institution_id: files::institution(),
                environment_id: files::environment(),
                genesis_hash: genesis,
                committed_roster_hash: hash,
                now: wall_clock(),
                node_id: node_id.clone(),
                transport_key,
                generation,
                build_hash,
                journal: Some(journal.clone()),
            },
        )?;
        let sender = transport.sender();
        if let Some((trust, floor, retained)) = witness {
            return run_witness(context, transport, trust, floor, &retained, &node_id).await;
        }
        let operator = match operator_listen {
            Some(address) => Some(operator_api(&dir, address, transport.stats_reader(), journal, operator_admins, operator_core.clone(), content.clone()).await?),
            None => None,
        };
        let publisher = authority.map(|authority| {
            let (stop, stopped) = oneshot::channel();
            let task = tokio::spawn(publish_checkpoints(
                sender.clone(),
                roster.clone(),
                node_id.clone(),
                move || authority.checkpoint(),
                Duration::from_secs(5),
                stopped,
            ));
            (stop, task)
        });
        let peers = (role == Role::Signer && !check).then(|| tokio::spawn(publish_converged_peers(transport.stats_reader(), dir.join(files::CONVERGED_PEERS))));
        let (bridge, gateway) = Bridge::new(transport, 0, core_client, authority_handler);
        let bridge = match content {
            Some(store) => bridge.with_content(store)?,
            None => bridge,
        };
        let (stop, stopped) = oneshot::channel();
        let bridge_task = tokio::spawn(bridge.run(stopped));
        eprintln!("oic-node: {node_id} up as {role:?} (DEVELOPMENT topology)");

        if check {
            let outcome = tokio::task::spawn_blocking({
                let gateway = gateway.clone();
                let handle = tokio::runtime::Handle::current();
                move || converged(&gateway, &sender, &handle, check_budget, check_require)
            })
            .await
            .map_err(|_| OicError::internal("the check task panicked"))?;
            let _ = stop.send(());
            let _ = bridge_task.await;
            return outcome;
        }
        drop(gateway);
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .map_err(|e| OicError::internal(format!("installing the SIGTERM handler failed: {e}")))?;
        let (stop_publisher, mut publisher) = match publisher {
            Some((stop, task)) => (Some(stop), Some(task)),
            None => (None, None),
        };
        let published = async {
            match publisher.as_mut() {
                Some(task) => task.await.map_err(|_| OicError::internal("the checkpoint publisher panicked")).and_then(|r| r),
                None => std::future::pending().await,
            }
        };
        let outcome = tokio::select! {
            _ = sigterm.recv() => Ok(()),
            _ = tokio::signal::ctrl_c() => Ok(()),
            // The publisher ends only on error; witnessing must not lapse silently.
            result = published => result.and(Err(OicError::internal("the checkpoint publisher stopped"))),
        };
        eprintln!("oic-node: {node_id} stopping");
        if let Some(stop) = stop_publisher {
            let _ = stop.send(());
        }
        if let Some(task) = publisher {
            let _ = task.await;
        }
        let _ = stop.send(());
        let _ = bridge_task.await;
        if let Some(operator) = operator {
            operator.abort();
        }
        if let Some(task) = peers {
            task.abort();
            let _ = task.await;
            let _ = std::fs::remove_file(dir.join(files::CONVERGED_PEERS));
        }
        if role == Role::Signer {
            let _ = std::fs::write(dir.join("stop"), []);
        }
        outcome
    })?;
    if let Some(mut core) = core {
        core.finish()?;
    }
    Ok(())
}

/// Keep `path` (`files::CONVERGED_PEERS`) equal to the peers this signer's
/// transport currently sees, checked every second and rewritten only when
/// the set changes. A file left by an earlier run is removed first, so the
/// key ceremony commands never read a view this run did not publish. A
/// failed write is retried on the next check.
async fn publish_converged_peers(stats: oic_node::StatsReader, path: PathBuf) {
    let _ = std::fs::remove_file(&path);
    let mut published = None;
    loop {
        let peers = stats.stats().converged_peers;
        if published.as_ref() != Some(&peers) && files::replace_canonical(&path, &peers).is_ok() {
            published = Some(peers);
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Gateway-view convergence: every signer answers a read-only Status probe
/// through its control channel, and a nonmutating probe reaches the
/// authority. Status cannot decode as an AuthorityRequest, so the authority
/// probe cannot mutate anything (the same argument as the integration
/// harness).
fn converged(gateway: &oic_service_signer_net::Gateway, sender: &oic_node::SendHandle, handle: &tokio::runtime::Handle, budget: Duration, require: usize) -> OicResult<()> {
    let require = require.min(provision::SIGNERS);
    let started = Instant::now();
    let deadline = started + budget;
    // Round-robin until `require` signers have answered: with a signer down,
    // a strict in-order wait would burn the whole budget on the dead node.
    let mut responded = std::collections::BTreeSet::new();
    let mut last_error: Option<OicError> = None;
    while responded.len() < require {
        for index in 0..provision::SIGNERS {
            if responded.contains(&index) {
                continue;
            }
            let client = gateway.signer(files::node_id(index));
            let probe = SessionControl::Status {
                request_id: 90_000 + index as u64,
                session_id: SigningSessionId::unchecked("oic-node-check-no-session"),
            };
            match client.request(probe, None) {
                Ok(reply) => {
                    let code = reply.result.err().map(|e| e.code);
                    if code == Some(ErrorCode::NotFound) {
                        responded.insert(index);
                    } else {
                        return Err(OicError::internal(format!("signer {index} returned an unexpected probe reply: {code:?}")));
                    }
                }
                Err(e) if matches!(e.code, ErrorCode::RosterMismatch | ErrorCode::AuthorityUnavailable | ErrorCode::Conflict) => {
                    last_error = Some(e);
                }
                Err(e) => return Err(e),
            }
        }
        if responded.len() >= require {
            break;
        }
        if Instant::now() >= deadline {
            let detail = last_error.map(|e| e.to_string()).unwrap_or_else(|| "no probe error".into());
            return Err(OicError::new(
                ErrorCode::AuthorityUnavailable,
                format!("only {}/{require} required signers converged within {budget:?}; last error: {detail}", responded.len()),
            ));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let probe = PeerFrameV1::encode_confidential(
        &SessionControl::Status { request_id: 99_000, session_id: SigningSessionId::unchecked("oic-node-check-no-session") },
        0,
        FrameKind::Content,
        MAX_BODY_LEN,
    )
    .map_err(|_| OicError::internal("encoding the authority probe failed"))?;
    loop {
        match handle.block_on(sender.send(&files::node_id(provision::AUTHORITY), 12, probe.clone())) {
            Ok(()) => break,
            Err(e) if matches!(e.code, ErrorCode::RosterMismatch | ErrorCode::Conflict) => {
                if Instant::now() >= deadline {
                    return Err(OicError::new(e.code, format!("the authority link did not converge within {budget:?}; last error: {e}")));
                }
            }
            Err(e) => return Err(e),
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    println!("READY: topology converged in {}ms (development reference topology)", started.elapsed().as_millis());
    Ok(())
}

/// Open (creating if absent) the development authority's store at `path`
/// and take its writer fence.
///
/// The snapshot is sealed at rest under `storage_key` (Class C, RFC 0003
/// §8.1). With `witness`, the store is opened with
/// `FileAuthorityStore::open_sealed_with_witness`: a snapshot older than the
/// witness's retained checkpoint, or one that differs from it at the same
/// commit sequence, is refused with `RecoveryRequired`, which catches a
/// whole-directory rollback the local high-water mark cannot. `provision`
/// passes `None` once, to create the store and its first checkpoint.
pub(crate) fn open_authority(
    path: &Path,
    witness: Option<&SignedCheckpoint>,
    admins: &AdminTrust,
    key: SigningKey,
    storage_key: oic_at_rest::AtRestKey,
) -> OicResult<Arc<Authority<FileAuthorityStore>>> {
    let store = Arc::new(match witness {
        Some(checkpoint) => FileAuthorityStore::open_sealed_with_witness(path, checkpoint, &key.verifying_key(), storage_key)?,
        None => FileAuthorityStore::open_sealed(path, None, storage_key)?,
    });
    let fence = store.read(|s| s.fence_token)?;
    Ok(Arc::new(Authority::open(
        store,
        fence,
        AuthorityConfig {
            institution_id: files::institution(),
            environment_id: files::environment(),
            authority_key_id: files::authority_key_id(),
            admin_keys: admin_keys(admins)?,
            admin_quorum: admins.threshold as u8,
            freeze_responders: vec![],
            release_receipt_ttl_seconds: 60,
            max_clock_skew_seconds: 30,
        },
        key,
        Arc::new(SystemClock),
    )?))
}

fn admin_keys(admins: &AdminTrust) -> OicResult<Vec<(CredentialId, oic_policy_kernel::AdminKey)>> {
    admins
        .credentials
        .iter()
        .map(|(id, key)| {
            let bytes: [u8; 32] = key.bytes.as_slice().try_into().map_err(|_| OicError::invalid_request("admin key length"))?;
            Ok((id.clone(), ed25519_dalek::VerifyingKey::from_bytes(&bytes).map_err(|_| OicError::invalid_request("admin key point"))?.into()))
        })
        .collect()
}

fn authority_handler(authority: Arc<Authority<FileAuthorityStore>>, roster: &SignedRoster, node_id: &NodeId) -> AuthorityHandler {
    // Reserved exposure whose approvals expired is released even if the
    // coordinator that reserved it is gone.
    oic_authorization_state::spawn_approval_expiry_sweep(&authority, Duration::from_secs(5));
    let roster = roster.clone();
    let node_id = node_id.clone();
    Arc::new(move |from: &NodeId, frame: &[u8]| {
        // Decoding is the server's job; this closure only routes.
        let _ = AuthorityRequest::decode(frame, 0, MAX_BODY_LEN);
        AuthorityRpcServer::new(authority.as_ref(), &roster, &node_id)?.handle(from, frame)
    })
}

/// Read a canonical file kept outside a node directory, with the same
/// private-mode checks as the node's own files.
fn read_outside<T: serde::de::DeserializeOwned>(path: &Path) -> OicResult<T> {
    let dir = path.parent().ok_or_else(|| OicError::invalid_request(format!("{} has no directory", path.display())))?;
    let name = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| OicError::invalid_request(format!("{} has no file name", path.display())))?;
    files::read_canonical(dir, name)
}

/// The witness's trust anchors from its node directory. It keeps the whole
/// roster chain in `roster-chain.bin` (a witness must validate every epoch
/// from genesis) and appends the next epoch when `readmit` staged one, only
/// after the extended chain validates at `now`.
/// Development honesty: each epoch's committed hash is its own roster hash,
/// as everywhere else in this runner; a production witness takes them from
/// the authority's ordered activations.
fn witness_trust(dir: &Path, roster: &SignedRoster, admins: &AdminTrust, now: UnixSeconds) -> OicResult<WitnessTrust> {
    let mut chain: Vec<SignedRoster> = files::read_canonical(dir, "roster-chain.bin")?;
    let last = chain.last().ok_or_else(|| OicError::invalid_request("roster-chain.bin is empty"))?.body.roster_epoch;
    let extended = roster.body.roster_epoch == last + 1;
    if extended {
        chain.push(roster.clone());
    } else if roster.body.roster_epoch != last || chain.last().map(|r| roster_hash(&r.body)).transpose()? != Some(roster_hash(&roster.body)?) {
        return Err(OicError::new(ErrorCode::RosterMismatch, "the witness missed a roster epoch; restore its roster chain"));
    }
    let authority_key = ed25519_dalek::VerifyingKey::from_bytes(&files::read_key32(dir, "authority.pub")?)
        .map_err(|_| OicError::invalid_request("authority.pub is not a valid Ed25519 point"))?;
    let trust = WitnessTrust {
        institution_id: files::institution(),
        environment_id: files::environment(),
        witness_id: files::node_id(provision::WITNESS),
        admins: admins.clone(),
        committed_roster_hashes: chain.iter().map(|r| Ok((r.body.roster_epoch, roster_hash(&r.body)?))).collect::<OicResult<_>>()?,
        rosters: chain,
        authority: ServiceKey { node_id: files::node_id(provision::AUTHORITY), key_id: files::authority_key_id(), key: authority_key },
        audits: vec![],
        operations: None,
        policy_admin_keys: admin_keys(admins)?,
        policy_admin_quorum: admins.threshold as u8,
    };
    trust.validate(now)?;
    if extended {
        files::replace_canonical(&dir.join("roster-chain.bin"), &trust.rosters)?;
    }
    Ok(trust)
}

/// Follow the authority's checkpoints until SIGTERM/SIGINT, retaining the
/// synced journal floor and newest authority checkpoint in `retained` after
/// every change (floor first, each file replaced atomically).
async fn run_witness(
    context: cruntime::Context,
    transport: Transport,
    trust: WitnessTrust,
    floor: JournalFloor,
    retained: &Path,
    node_id: &NodeId,
) -> OicResult<()> {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let witness = Witness::open(context.child("witness"), "witness".into(), trust, floor, clock.now()).await?;
    let (publish, mut progress) = tokio::sync::watch::channel(WitnessProgress {
        floor: witness.floor(),
        quarantined: witness.quarantined(),
        authority_checkpoint: witness.authority_checkpoint().cloned(),
    });
    let (stop, stopped) = oneshot::channel();
    let follower = tokio::spawn(follow_witness(transport, witness, clock, stopped, publish));
    eprintln!("oic-node: {node_id} up as Witness (DEVELOPMENT topology)");
    let retain = async {
        while progress.changed().await.is_ok() {
            let current = progress.borrow_and_update().clone();
            files::replace_canonical(&retained.join("floor"), &current.floor)?;
            if let Some(checkpoint) = &current.authority_checkpoint {
                files::replace_canonical(&retained.join("authority-checkpoint"), checkpoint)?;
            }
            if current.quarantined {
                eprintln!("oic-node: {node_id} QUARANTINED: conflicting signed checkpoints retained as evidence");
            }
        }
        OicResult::Ok(())
    };
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|e| OicError::internal(format!("installing the SIGTERM handler failed: {e}")))?;
    let retained = tokio::select! {
        _ = sigterm.recv() => Ok(()),
        _ = tokio::signal::ctrl_c() => Ok(()),
        result = retain => result,
    };
    eprintln!("oic-node: {node_id} stopping");
    let _ = stop.send(());
    let followed = follower.await.map_err(|_| OicError::internal("the witness follower panicked"))?;
    retained?;
    followed.map(|_| ())
}

/// Start the operator node API for this node on `address`. A signer serves
/// its signer-core's status, sessions, and halt; a gateway also serves its
/// sealed content store (the same one its bridge serves materials from).
/// Roster proposals are checked against the provisioned admin trust.
async fn operator_api(
    dir: &Path,
    address: std::net::SocketAddr,
    stats: oic_node::StatsReader,
    journal: Arc<dyn oic_audit::AuditLog>,
    admins: AdminTrust,
    core: Option<ipc::Client>,
    content: Option<Arc<oic_service_signer_net::content::ContentStore>>,
) -> OicResult<tokio::task::JoinHandle<()>> {
    let token = files::read_private(dir, "operator.token")?;
    let mut api = oic_service_signer_net::operator::OperatorApi::new(stats, journal, vec![oic_canonical_encoding::sha256(&token)])?.with_admins(admins);
    if let Some(core) = core {
        api = api.with_signer_core(core);
    }
    if let Some(store) = content {
        api = api.with_content(store);
    }
    let listener = tokio::net::TcpListener::bind(address)
        .await
        .map_err(|e| OicError::internal(format!("binding the operator API on {address}: {e}")))?;
    let router = api.router();
    Ok(tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    }))
}

struct CoreProcess {
    child: Child,
    socket: PathBuf,
    dir: PathBuf,
}

fn spawn_core(dir: &Path, halt_floor: &Path) -> OicResult<CoreProcess> {
    fn io<E: std::fmt::Display>(what: &'static str) -> impl Fn(E) -> OicError {
        move |e| OicError::internal(format!("{what}: {e}"))
    }
    for stale in ["ready", "stop", "core.sock"] {
        let _ = std::fs::remove_file(dir.join(stale));
    }
    let exe = std::env::current_exe().map_err(io("resolving the runner executable"))?;
    let child = ProcessCommand::new(exe)
        .args(["core", "--dir"])
        .arg(dir)
        .arg("--halt-floor")
        .arg(halt_floor)
        .stdin(Stdio::null())
        .spawn()
        .map_err(io("spawning the signer core"))?;
    let mut process = CoreProcess { child, socket: dir.join("core.sock"), dir: dir.to_path_buf() };
    let start = Instant::now();
    while !process.dir.join("ready").exists() {
        if let Some(status) = process.child.try_wait().map_err(io("waiting for the signer core"))? {
            return Err(OicError::internal(format!("the signer core exited during startup: {status}")));
        }
        if start.elapsed() > Duration::from_secs(30) {
            let _ = process.child.kill();
            return Err(OicError::internal("the signer core missed its startup deadline"));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(process)
}

impl CoreProcess {
    fn finish(&mut self) -> OicResult<()> {
        let _ = std::fs::write(self.dir.join("stop"), []);
        let start = Instant::now();
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) if status.success() => return Ok(()),
                Ok(Some(status)) => return Err(OicError::internal(format!("the signer core exited with {status}"))),
                Ok(None) if start.elapsed() > Duration::from_secs(10) => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    return Err(OicError::internal("the signer core missed its shutdown deadline"));
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(50)),
                Err(e) => return Err(OicError::internal(format!("waiting for the signer core: {e}"))),
            }
        }
    }
}

impl Drop for CoreProcess {
    fn drop(&mut self) {
        let _ = std::fs::write(self.dir.join("stop"), []);
        for _ in 0..200 {
            if self.child.try_wait().ok().flatten().is_some() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
