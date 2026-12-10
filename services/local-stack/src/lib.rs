//! # oic-service-local-stack
//!
//! Development-only D1 custody composition. Not a production deployment profile.
//! Not audited; never use it with real funds.
//!
//! One process runs the API, one D1 authority, the coordinator with
//! co-resident signers (EVM 1-of-1 development key, Solana FROST 2-of-3), the
//! broadcaster, the reconciler and durable EVM and Solana simulators, all on
//! local files under one state directory.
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

mod chain;
mod dev_admin;
mod http;
mod provision;
mod storage;
mod users;
pub use chain::{Action, Chain, Control, Outcome};
pub use provision::bootstrap;

use ed25519_dalek::SigningKey;
use fs2::FileExt;
use oic_authorization_state::{
    Authority, AuthorityConfig, AuthorityStore, Clock, FileAuthorityStore, SystemClock,
};
use oic_crypto_provider::{CryptoProvider, PeerMessage, ProtocolStep};
use oic_crypto_provider_dev::DevSingleKeyProvider;
use oic_domain_types::*;
use oic_one_time_state_ledger::{ExternalHighWater, FileLedger};
use oic_service_api::{Api, ApiCredential, ApiStore, Catalog, Scope};
use oic_service_broadcaster::{Broadcaster, FileSubmissionStore};
use oic_service_coordinator::{Coordinator, FileOperationStore, InProcessSigner, SignerEndpoint};
use oic_service_reconciler::*;
use oic_signer::{FileGenerationStore, Signer, SignerIdentity, SigningMaterials, TrustRoots};
use provision::*;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    os::unix::fs::OpenOptionsExt,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};
use storage::*;

/// Profile label reported by the catalog and the binary; every surface
/// states it.
pub const PROFILE: &str = "DEVELOPMENT-ONLY local simulators / single D1 authority";

/// Owns the exclusive process lock for all local stores. Keep the returned
/// router alive only while this Arc is alive; every route retains it.
pub struct Stack {
    api: Arc<Api<FileAuthorityStore>>,
    chains: Arc<chain::DurableChains>,
    provisioned: Provisioned,
    operator_hash: Hash32,
    faults: bool,
    events_public_key: [u8; 32],
    /// DEVELOPMENT-ONLY admin and freeze-responder keys; `None` for installs
    /// bootstrapped before they were kept.
    dev_admin: Option<dev_admin::DevelopmentAdminKeys>,
    /// Super wallet users on the Solana FROST key (see `users.rs`).
    users: Arc<users::LocalUsers>,
    /// Asset hashes in the material enrollment the signers loaded at open.
    /// A token enrolled later reaches the signers only after a restart.
    signer_assets: std::collections::BTreeSet<Hash32>,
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
        const PERSISTED: [&str; 16] = [
            "ready.json",
            "authority.json",
            "api.sqlite",
            "coordinator.jsonl",
            "submissions.jsonl",
            "operations.json",
            "simulator.jsonl",
            "simulator.floor",
            "ledger-0",
            "ledger-1",
            "ledger-2",
            "ledger-3",
            "generation-0.json",
            "generation-1.json",
            "generation-2.json",
            "generation-3.json",
        ];
        if !initial {
            if !state.join("provisioned.json").is_file() {
                // Deletion is only safe advice when no persisted store exists:
                // a directory that lost provisioned.json but kept journals or
                // secrets is an incomplete installation to restore, not a
                // never-provisioned one to discard.
                let residue = PERSISTED.iter().any(|n| state.join(n).exists())
                    || state.join("secrets.json").exists();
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
            for name in PERSISTED {
                if !state.join(name).is_file() {
                    return Err(io(format!(
                        "missing persisted {name}; refusing to open a provisioned installation with incomplete stores. fix: restore the complete state directory from your copy; do not delete stores or bootstrap again — payment state may be unresolved"
                    )));
                }
            }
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
        let probe: SchemaProbe = read(&state.join("provisioned.json"))?;
        if probe.schema_version == 1 {
            return Err(OicError::new(
                ErrorCode::RecoveryRequired,
                "local stack storage: this install was provisioned before signers required an admin-signed material enrollment (schema 1), and it cannot be upgraded in place. It holds only development simulator funds and payments, which do not carry over. fix: delete the install directory and run scripts/local-stack/bootstrap.sh again",
            ));
        }
        let p: Provisioned = read(&state.join("provisioned.json"))?;
        let secrets: Secrets = read(&state.join("secrets.json"))?;
        let dev_admin = dev_admin::DevelopmentAdminKeys::load(state, &p)?;
        if p.schema_version != 2
            || p.keys.len() != 2
            || p.sealed.len() != 2
            || p.wallets.len() != 2
            || p.assets.len() != 2
            || p.destinations.len() != 2
            || p.profiles.len() != 2
            || secrets.sealing.len() != 4
        {
            return Err(io("invalid local provisioning format"));
        }
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let store = Arc::new(FileAuthorityStore::open(
            state.join("authority.json"),
            None,
        )?);
        let fence = store.read(|s| s.fence_token)?;
        let authority = Arc::new(Authority::open(
            store,
            fence,
            AuthorityConfig {
                institution_id: inst(),
                environment_id: environment(),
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
        let api_store = Arc::new(ApiStore::open(state.join("api.sqlite"), inst(), environment())?);
        // A token enrolled through `POST /v1/assets/proposals` or a super
        // wallet user produced a newer admin-signed enrollment; the signers
        // check its quorum again.
        let enrolled = users::material_enrollment(state, &p.material_enrollment, &api_store)?;
        let signer_assets = enrolled.assets.clone();
        let roots = TrustRoots {
            authority_key_id: authority_key_id(),
            authority_pubkey: authority.verifying_key(),
            admin_keys: admins(&p)?,
            admin_quorum: 2,
            approvers: approver_credentials(&p)?,
            accepted_verifier_builds: builds(),
            chain_profiles: p.profiles.clone(),
            enrolled_materials: Some(enrolled.clone()),
            max_clock_skew_seconds: 30,
        };
        let adapter_list = adapters();
        let mut signers = Vec::new();
        let mut endpoints: Vec<Arc<dyn SignerEndpoint>> = Vec::new();
        let mut validators = Vec::new();
        let fail = Arc::new(AtomicBool::new(fail_after_release));
        for (key_index, key) in p.keys.iter().enumerate() {
            for (participant, sealed) in &p.sealed[key_index] {
                let i = signers.len();
                let provider: Arc<dyn CryptoProvider> = if key_index == 0 {
                    Arc::new(DevSingleKeyProvider::with_os_rng(
                        SchemeId::EcdsaSecp256k1Keccak256Prehashed,
                        secrets.sealing[i],
                    )?)
                } else {
                    let frost = users::provider(state, &secrets.sealing[i], participant, i, &authority)?;
                    validators.push(frost.clone());
                    frost
                };
                let signer = Arc::new(Signer::open(
                    SignerIdentity {
                        participant_id: participant.clone(),
                        institution_id: inst(),
                        environment_id: environment(),
                    },
                    roots.clone(),
                    BTreeMap::from([(
                        p.profiles[key_index].adapter_id.clone(),
                        adapter_list[key_index].clone(),
                    )]),
                    provider,
                    Arc::new(FileLedger::open_fenced(
                        state.join(format!("ledger-{i}")),
                        Arc::new(AuthorityLedgerMark {
                            authority: authority.clone(),
                            ledger_id: format!("local-signer-ledger-{i}"),
                        }),
                    )?),
                    Arc::new(FileGenerationStore::new(
                        state.join(format!("generation-{i}.json")),
                    )),
                )?);
                signer.load_key(key, sealed)?;
                endpoints.push(Arc::new(ReleaseFault {
                    inner: InProcessSigner(signer.clone()),
                    fail: fail.clone(),
                }));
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
        let chains = chain::DurableChains::open(
            &state.join("simulator.jsonl"),
            p.genesis,
            p.simulator_seeds,
            (
                p.wallets[0].address.as_slice().try_into().map_err(io)?,
                p.wallets[1].address.as_slice().try_into().map_err(io)?,
            ),
        )?;
        let (evm, solana) = chains.simulators()?;
        let frost_signers = signers.iter().skip(p.sealed[0].len()).cloned();
        let users = users::LocalUsers::open(state, &p, &p.keys[1], validators.into_iter().zip(frost_signers).collect(), &signers, api_store.clone(), enrolled.clone())?;
        let desk = users.desk(api_store.clone());
        let coordinator = Arc::new(Coordinator::new(
            authority.clone(),
            endpoints,
            adapter_list.clone(),
            clock.clone(),
            Arc::new(FileOperationStore::open(state.join("coordinator.jsonl"))?),
        )?.with_user_endpoints(desk.clone()));
        // A previous process may have stopped mid-session: abort what never
        // reached release, mark the rest ISSUANCE_UNKNOWN (RFC 0003 §10).
        if let Some(e) = coordinator.recover().into_iter().find_map(|r| r.error) {
            return Err(e);
        }
        let mut broadcaster = Broadcaster::new(
            authority.clone(),
            Arc::new(FileSubmissionStore::open(state.join("submissions.jsonl"))?),
            clock.clone(),
        );
        for (i, chain) in [Chain::Evm, Chain::Solana].iter().enumerate() {
            broadcaster.register_network(
                p.profiles[i].clone(),
                adapter_list[i].clone(),
                chains.client(*chain, clock.clone())?,
            )?;
        }
        broadcaster.recover()?;
        let reconciler = Arc::new(Reconciler::open(
            Arc::new(OperationsStore::open(state.join("operations.json"))?),
            inst(),
            environment(),
            KeyId::unchecked("local-reconciler-events"),
            SigningKey::from_bytes(&secrets.events),
        )?);
        let mut catalog = Catalog::default();
        catalog.vaults.insert(vault_id(), vault());
        for (i, adapter) in adapter_list.iter().enumerate() {
            catalog
                .wallets
                .insert(p.wallets[i].chain_wallet_id.clone(), p.wallets[i].clone());
            catalog
                .keys
                .insert(p.keys[i].key_id.clone(), p.keys[i].clone());
            catalog
                .assets
                .insert(p.assets[i].asset_id.clone(), p.assets[i].clone());
            catalog.destinations.insert(
                (
                    p.destinations[i].destination_id.clone(),
                    p.destinations[i].version,
                ),
                p.destinations[i].clone(),
            );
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
        catalog.evidence.insert(
            p.profiles[0].chain_profile_id.clone(),
            Arc::new(oic_service_builder::EvmSimulatorEvidence(evm)),
        );
        catalog.evidence.insert(
            p.profiles[1].chain_profile_id.clone(),
            Arc::new(oic_service_builder::SolanaSimulatorEvidence(solana)),
        );
        let credentials = [
            (
                &secrets.console,
                proposer(),
                // The console's server bridge also enrolls super wallet users.
                vec![Scope::Read, Scope::Propose, Scope::Submit, Scope::ManageUsers],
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
            tokens: Default::default(),
            checks: oic_service_api::PreSignChecks::from_env()?,
        });
        api.install_material_enrollment(&enrolled)?;
        protect_files(state)?;
        Ok(Arc::new(Self {
            api,
            chains,
            provisioned: p,
            operator_hash: oic_canonical_encoding::sha256(secrets.operator.as_bytes()),
            faults,
            events_public_key: SigningKey::from_bytes(&secrets.events)
                .verifying_key()
                .to_bytes(),
            dev_admin,
            users,
            signer_assets,
            _lock: lock,
        }))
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
    /// wallet user's, so the console can send from it. `signer_assets`
    /// lists the asset IDs the running signers can sign for: the signers
    /// load the material enrollment once at open, so a token enrolled since
    /// then is missing until the stack restarts, and a console shows it as
    /// needing a restart instead of offering a send.
    ///
    /// Verify: `cargo test -p oic-service-local-stack --test money_loop`
    pub fn catalog(&self) -> OicResult<Value> {
        let p = &self.provisioned;
        let policy = self.api.coordinator.authority().active_policy().ok().flatten().unwrap_or_else(|| p.policy.clone());
        // Provisioned wallets first, in provisioning order (the console's
        // default source is the first active one), then enrolled ones.
        let mut wallets = p.wallets.clone();
        wallets.extend(self.api.wallets()?.into_iter().filter(|w| p.wallets.iter().all(|x| x.chain_wallet_id != w.chain_wallet_id)));
        // Registry assets the running signers can sign for; an enrolled token
        // missing here needs a stack restart before it can be sent.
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
            .filter(|a| oic_policy_kernel::asset_hash(a).is_ok_and(|h| self.signer_assets.contains(&h)))
            .map(|a| a.asset_id)
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        Ok(json!({"signer_assets":signer_assets,"schema_version":1,"profile":PROFILE,"institution_id":inst(),"environment_id":environment(),"proposer_credential_id":proposer(),"approver_credential_id":approver(),"vaults":[vault()],"wallets":wallets,"assets":p.assets,"destinations":p.destinations,"profiles":p.profiles,"keys":p.keys,"policy":policy,"event_verifying_key":hex::encode(self.events_public_key),"authority_verifying_key":hex::encode(self.api.coordinator.authority().verifying_key().to_bytes()),"backend_limits":{"evm":"DEVELOPMENT 1-of-1 secp256k1","solana":"FROST 2-of-3, co-resident in one development process","recovery":"local files only; no independent rollback witness"}}))
    }
    fn enroll(&self) -> OicResult<()> {
        for (wallet, asset) in self.provisioned.wallets.iter().zip(&self.provisioned.assets) {
            self.monitor(wallet, asset)?;
        }
        Ok(())
    }
    /// Enroll `wallet`'s address with the reconciler for `asset` and
    /// activate it, so deposits post to the journal and checkpoints include
    /// it. Safe to repeat: an enrolled address is kept and an active one is
    /// not activated again.
    ///
    /// Verify: `cargo test -p oic-service-local-stack --test money_loop super_wallet`
    pub(crate) fn monitor(&self, wallet: &ChainWallet, asset: &Asset) -> OicResult<()> {
        let id = DepositAddressId::unchecked(wallet.chain_wallet_id.to_string());
        self.api.reconciler.enroll(
            DepositAddress {
                deposit_address_id: id.clone(),
                institution_id: inst(),
                environment_id: environment(),
                vault_id: wallet.vault_id.clone(),
                chain_wallet_id: Some(wallet.chain_wallet_id.clone()),
                chain_profile_id: wallet.chain_profile_id.clone(),
                network_id: wallet.network_id.clone(),
                address: wallet.address.clone(),
                address_display: wallet.address_display.clone(),
                custody: AddressCustody::Controlled,
                supported_assets: vec![asset.asset_id.clone()],
                routing_reference: None,
                state: DepositAddressState::Inactive,
                created_at: self.api.clock.now(),
                retired_at: None,
            },
            std::slice::from_ref(asset),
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
    fn sync(&self) -> OicResult<Value> {
        let (evm, solana) = self.chains.simulators()?;
        let sources: Vec<Box<dyn BlockSource>> = vec![
            Box::new(EvmBlocks(evm.clone())),
            Box::new(SolanaBlocks(solana.clone())),
        ];
        let families = self
            .api
            .coordinator
            .authority()
            .store()
            .read(|s| s.families.keys().cloned().collect::<Vec<_>>())?;
        for family in families {
            if self.api.broadcaster.record(&family)?.is_some() {
                self.api.broadcaster.poll(&family)?;
            }
        }
        let native = self
            .provisioned
            .assets
            .iter()
            .map(|a| (a.network_id.clone(), a.asset_id.clone()))
            .collect();
        let reservations = outstanding_reservations(
            self.api.coordinator.authority().store().as_ref(),
            // API-enrolled wallets too, such as a super wallet user's.
            &self.api.wallets()?,
            &native,
        )?;
        let mut checkpoints = Vec::new();
        for source in &sources {
            self.api.reconciler.sync(source.as_ref())?;
            checkpoints.push(
                self.api
                    .reconciler
                    .reconcile(source.as_ref(), &reservations)?,
            );
        }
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
        // The provisioned wallets first (one per chain, in source order),
        // then API-enrolled wallets such as a super wallet user's; the
        // console finds each by `holdings.chain_wallet_id`.
        let p = &self.provisioned;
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
            balances.push(json!({"chain":if i==0 {"evm"} else {"solana"},"head":source.head(),"wallet_balance":source.balance(&source.head(),&wallet.address,&AssetKind::Native)?,"beneficiary_balance":source.balance(&source.head(),&p.destinations[i].address,&AssetKind::Native)?,"holdings":self.api.reconciler.holdings(&wallet.chain_wallet_id,&p.assets[i].asset_id,*reservations.get(&(wallet.chain_wallet_id.clone(),p.assets[i].asset_id.clone())).unwrap_or(&Amount::ZERO))?}));
        }
        Ok(json!({"balances":balances,"checkpoints":checkpoints}))
    }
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

struct ReleaseFault {
    inner: InProcessSigner,
    fail: Arc<AtomicBool>,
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
        self.inner.open_session(e, m, n)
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
        let output = self.inner.release(s, r, n)?;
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
