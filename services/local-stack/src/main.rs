//! `oic-local-stack`: DEVELOPMENT ONLY command line for the local D1 stack.
//! Not audited; never use it with real funds.
//!
//! How to use it:
//!
//! 1. `oic-local-stack bootstrap --state <dir> --handoff <dir outside state>
//!    --approver-public-key <hex>` provisions once and writes scoped
//!    credentials to the handoff directory.
//! 2. `oic-local-stack start --state <dir> [--listen 127.0.0.1:8787]
//!    [--ready-file <path>] [--enable-faults]` serves the HTTP API.
//! 3. `oic-local-stack intent --catalog <catalog.json> --chain evm|solana
//!    --id <id> --amount <n> --max-fee <n> --out <file>` writes an unsigned
//!    transfer intent for the approver to sign.
//!
//! `--fail-after-release` (with `--enable-faults`) makes the first signer
//! release after start fail once, after the authority release, for testing
//! `ISSUANCE_UNKNOWN`. See the library
//! docs of `oic_service_local_stack` and `tests/money_loop.rs`.
use clap::{Parser, Subcommand};
use oic_authorization_state::{Clock, SystemClock};
use oic_domain_types::*;
use oic_service_local_stack::{bootstrap, Stack};
use std::{io::Write, net::SocketAddr, os::unix::fs::OpenOptionsExt, path::PathBuf};

#[derive(Parser)]
#[command(about = "DEVELOPMENT ONLY: durable local D1 custody and native chain simulators")]
struct Args {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    Bootstrap {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        handoff: PathBuf,
        #[arg(long)]
        approver_public_key: String,
        /// `simulator` (local chains, CI) or `testnet` (Sepolia, Solana
        /// devnet, Bitcoin signet, XRPL testnet; run `keys` first). `mainnet` is refused
        /// unless the compiled, reviewed gate enables it.
        #[arg(long, default_value = "simulator", value_parser = ["simulator", "testnet", "mainnet"])]
        network: String,
        /// Different people who must approve each transfer (`testnet` and
        /// `mainnet`). With 2, add two people's approval keys before sending.
        #[arg(long, default_value_t = 1)]
        required_approvals: u8,
    },
    /// Run (once) the testnet 2-of-3 key ceremonies and print the funding
    /// addresses as JSON. Later runs print the same addresses.
    Keys {
        #[arg(long)]
        state: PathBuf,
    },
    /// Seal, once, an installation provisioned before its Class C stores
    /// were encrypted at rest. Stop the server first; safe to rerun.
    SealState {
        #[arg(long)]
        state: PathBuf,
    },
    /// Write an unsigned native transfer intent from the enrolled public catalog.
    Intent {
        #[arg(long)]
        catalog: PathBuf,
        #[arg(long, value_parser = ["evm", "solana", "bitcoin"])]
        chain: String,
        #[arg(long)]
        id: String,
        #[arg(long)]
        amount: u128,
        #[arg(long)]
        max_fee: u128,
        #[arg(long)]
        out: PathBuf,
    },
    Start {
        #[arg(long)]
        state: PathBuf,
        #[arg(long, default_value = "127.0.0.1:8787")]
        listen: SocketAddr,
        #[arg(long)]
        ready_file: Option<PathBuf>,
        #[arg(long)]
        enable_faults: bool,
        #[arg(long)]
        fail_after_release: bool,
        /// Also serve the browser approver on this loopback address, a
        /// separate origin from the console (for example 127.0.0.1:8788).
        #[arg(long, requires = "approver_web")]
        approver_listen: Option<SocketAddr>,
        /// The bundle built by scripts/local-stack/build-approval-web.sh.
        #[arg(long)]
        approver_web: Option<PathBuf>,
        /// Also accept the approver at this origin, when a forwarding proxy
        /// (an Amp portal, a Codespaces port) serves it, e.g. https://x.example.
        #[arg(long, requires = "approver_listen")]
        approver_public_origin: Option<String>,
    },
}
#[tokio::main]
async fn main() -> std::process::ExitCode {
    match run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("oic-local-stack: error: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}
async fn run() -> Result<(), Box<dyn std::error::Error>> {
    match Args::parse().command {
        Command::Bootstrap {
            state,
            handoff,
            approver_public_key,
            network,
            required_approvals,
        } => {
            use oic_service_local_stack::{bootstrap_live, profile_label, NetworkKind};
            let key: [u8; 32] = hex::decode(approver_public_key)?
                .try_into()
                .map_err(|_| "approver public key must be 32 bytes")?;
            let kind = match network.as_str() {
                "testnet" => NetworkKind::Testnet,
                "mainnet" => NetworkKind::Mainnet,
                _ => NetworkKind::Simulator,
            };
            tokio::task::spawn_blocking(move || {
                if kind == NetworkKind::Simulator {
                    if required_approvals != 1 {
                        return Err(oic_domain_types::OicError::invalid_request("--required-approvals needs --network testnet"));
                    }
                    bootstrap(&state, &handoff, key)
                } else {
                    bootstrap_live(&state, &handoff, key, kind, required_approvals)
                }
            })
            .await??;
            println!("{}\nProvisioned; credentials written to separate private handoff files. Approval private key was not received.", profile_label(kind));
        }
        Command::Keys { state } => {
            use oic_service_local_stack::{live, testnet, NetworkKind};
            // The live RPC clients block; keep them off the async runtime.
            let addresses = tokio::task::spawn_blocking(move || {
                let record = testnet::key_ceremony(&state)?;
                let evidence_keys = testnet::evidence_keys(&state)?;
                let chains = live::LiveChains::connect(live::LiveConfig::from_env(NetworkKind::Testnet, false), &evidence_keys, record.chain_count()? == 4)?;
                testnet::scan_anchors(&state, &record, &chains)?;
                testnet::addresses(&record)
            })
            .await??;
            println!("{}", serde_json::to_string_pretty(&addresses)?);
        }
        Command::SealState { state } => {
            let report = tokio::task::spawn_blocking(move || oic_service_local_stack::seal_state(&state)).await??;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::Intent {
            catalog,
            chain,
            id,
            amount,
            max_fee,
            out,
        } => {
            let c: serde_json::Value = serde_json::from_slice(&std::fs::read(catalog)?)?;
            // Select by network, not position: the catalog lists each
            // chain's tokens right after its native asset.
            let list = |k: &str| c[k].as_array().cloned().unwrap_or_default();
            let networks: Vec<_> = list("profiles")
                .into_iter()
                .filter(|p| p["adapter_id"] == chain.as_str())
                .map(|p| p["network_id"].clone())
                .collect();
            let wallet = list("wallets")
                .into_iter()
                .find(|w| networks.contains(&w["network_id"]))
                .ok_or("catalog has no wallet on that chain")?;
            let network = wallet["network_id"].clone();
            let wallet: ChainWallet = serde_json::from_value(wallet)?;
            let asset: Asset = serde_json::from_value(
                list("assets")
                    .into_iter()
                    .find(|a| a["network_id"] == network && a["asset"] == "native")
                    .ok_or("catalog has no native asset on that chain")?,
            )?;
            let destination: CounterpartyDestination = serde_json::from_value(
                list("destinations")
                    .into_iter()
                    .find(|d| d["network_id"] == network)
                    .ok_or("catalog has no destination on that chain")?,
            )?;
            let intent = Intent {
                schema_version: 1,
                intent_id: IntentId::new(id).ok_or("invalid intent ID")?,
                institution_id: serde_json::from_value(c["institution_id"].clone())?,
                environment_id: serde_json::from_value(c["environment_id"].clone())?,
                vault_id: wallet.vault_id,
                chain_wallet_id: wallet.chain_wallet_id,
                chain_profile_id: wallet.chain_profile_id,
                operation: IntentOperation::AssetTransfer {
                    asset_id: asset.asset_id,
                    amount_base_units: Amount(amount),
                    destination_id: destination.destination_id,
                    destination_version: destination.version,
                },
                constraints: IntentConstraints {
                    max_network_fee_base_units: Amount(max_fee),
                    approval_mode: ApprovalMode::ExactCandidate,
                    maximum_successful_payments: 1,
                },
                purpose: OperationPurpose::Settlement,
                external_reference: "local simulator transfer".into(),
                proposer_credential_id: serde_json::from_value(
                    c["proposer_credential_id"].clone(),
                )?,
                created_at: SystemClock.now(),
            };
            let mut file = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(out)?;
            file.write_all(&serde_json::to_vec_pretty(&intent)?)?;
            file.sync_all()?;
            println!("Unsigned intent only; independent approval and submit are separate steps.");
        }
        Command::Start {
            state,
            listen,
            ready_file,
            enable_faults,
            fail_after_release,
            approver_listen,
            approver_web,
            approver_public_origin,
        } => {
            if !listen.ip().is_loopback() || approver_listen.is_some_and(|a| !a.ip().is_loopback()) {
                return Err("development server binds loopback only".into());
            }
            let install = std::fs::canonicalize(&state)?.parent().ok_or("state directory has no parent")?.to_path_buf();
            let stack = tokio::task::spawn_blocking(move || Stack::open(&state, enable_faults, fail_after_release)).await??;
            let listener = tokio::net::TcpListener::bind(listen).await?;
            let addr = listener.local_addr()?;
            if let Some(path) = ready_file {
                std::fs::write(
                    path,
                    serde_json::to_vec(
                        &serde_json::json!({"address":addr.to_string(),"pid":std::process::id()}),
                    )?,
                )?;
            }
            println!("Listening at http://{addr}; all routes require scoped credentials. {}", oic_service_local_stack::AUDIT_NOTICE);
            if let (Some(a), Some(web)) = (approver_listen, approver_web) {
                let listener = tokio::net::TcpListener::bind(a).await?;
                let a = listener.local_addr()?;
                let router = oic_service_local_stack::approver::router(oic_service_local_stack::approver::ApproverOrigin {
                    web,
                    install,
                    stack: format!("http://{addr}"),
                    origin: format!("http://{a}"),
                    public_origin: approver_public_origin,
                })
                .map_err(|e| e.to_string())?;
                println!("Browser approver at http://{a}/ (separate origin from the console).");
                tokio::spawn(async move { axum::serve(listener, router).await });
            }
            axum::serve(listener, stack.router())
                .with_graceful_shutdown(async {
                    let mut term =
                        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                            .expect("SIGTERM handler");
                    tokio::select! {_=tokio::signal::ctrl_c()=>{},_=term.recv()=>{}}
                })
                .await?;
        }
    }
    Ok(())
}
