//! RFC002 development HTTP contract. Intake never holds chain keys, signs an
//! arbitrary digest, or skips the builder, policy, authority, and signer path.
//! # oic-service-api
//!
//! RFC002 development HTTP contract. Intake never holds chain keys, signs an
//! arbitrary digest, or skips the builder, policy, authority, and signer path.
//! Mount behind institution-controlled TLS; bearer credentials are explicit,
//! scoped capabilities, not approval grants. No production launcher is implied.
//! Not audited; never use it with real funds.
//!
//! How to use it: fill an [`Api`] with its stores, the coordinator,
//! broadcaster and reconciler, a trusted [`Catalog`], the [`ApiCredential`]
//! roster and the enrolled approvers, then serve [`router`] (every route
//! needs a bearer; `services/api/openapi.json` lists them). A transfer goes
//! `POST /v1/intents` ([`Api::create`]), `POST /v1/intents/{id}/approvals`
//! ([`Api::approve`]), `POST /v1/intents/{id}/submit` ([`Api::submit`]), then
//! `POST /v1/operations/{id}/refresh` until the operation is final.
//! Configuration changes start at [`Api::propose_policy`] and its siblings
//! (see [`ConfigurationProposal`]); webhooks at [`WebhookRequest`]. Super
//! wallet users (FROST Ed25519; not audited, never use with real funds)
//! enroll with `POST /v1/users` and `POST /v1/users/{root}/passkeys`, and
//! their device answers each signing step under `/v1/users/{root}/sessions`
//! (see [`UserDesk`]).
//!
//! HTTP status mapping, with the `OicError` as the JSON body: a missing or
//! unknown bearer 401; `NotFound` 404; `ScopeMismatch`/`InvalidSignature`
//! 403; `InvalidRequest`/`UnsupportedCapability`/`UnverifiableTransaction`
//! 400; `AuthorityUnavailable`/`RecoveryRequired` 503; `Internal` 500; every
//! other code (conflicts, policy and approval refusals, freezes,
//! `IssuanceUncertain`) 409. Tests: `tests/http_flow.rs`
//! (`evm_http_approval_native_signature_execution_and_restart`,
//! `solana_http_approval_frost_execution_and_rent_budget`, the lost-ack,
//! racing and recovery cases) and `tests/governance.rs`.
mod assets;
mod checks;
mod governance;
mod http;
mod store;
mod users;
mod webhooks;
pub use assets::*;
pub use checks::*;
pub use governance::*;
pub use users::*;
pub use http::router;
pub use store::ApiStore;
pub use webhooks::*;

use oic_adapter_api::{ChainAdapter, ChainProfile};
use oic_approval_verifier::{verify_grant, ApproverCredential};
use oic_authorization_state::{AuthorityStore, Clock, IdempotencyKey};
use oic_canonical_encoding::sha256;
use oic_domain_types::*;
use oic_policy_kernel::intent_hash;
use oic_service_broadcaster::Broadcaster;
use oic_service_builder::{
    self as builder, BuildInputs, BuiltCandidate, EvidenceCommitment, EvidenceRequest,
    EvidenceSource,
};
use oic_service_coordinator::{Coordinator, Issuance, SigningJob};
use oic_service_reconciler::Reconciler;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::Arc};

/// A capability an API bearer credential holds on its vaults (RFC 0001 §13.3).
///
/// How to use: give each credential only the role it serves, as
/// `ApiCredential { scopes: vec![Scope::Audit], .. }` for an auditor. Roles:
/// `propose` creates and cancels intents; `approve` records signed grants;
/// `submit` dispatches approved intents (and may refresh them); `broadcast`
/// polls chain evidence for operations (`POST /v1/operations/{id}/refresh`);
/// `administer` creates vaults, proposes and signs configuration changes
/// (and satisfies `manage_users`);
/// `audit` reads everything including event replay, export, and webhook
/// subscriptions; `reconcile` posts signed journal corrections; `recover`
/// freezes a vault and proposes key ceremonies; `read` is plain read access;
/// `manage_users` enrolls and runs the lifecycle of super wallet users
/// (`/v1/users*` writes) without any other administrative power.
/// A scope gates a route only: transaction approval still needs signed
/// grants and configuration still needs administrative signatures. See
/// [`Scope::grants`] for the implied scopes and the
/// `every_scope_reaches_only_its_routes` test in `tests/governance.rs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    /// Plain read access.
    Read,
    /// Create and cancel intents.
    Propose,
    /// Record signed approval grants.
    Approve,
    /// Dispatch approved intents; also satisfies `Broadcast`.
    Submit,
    /// Poll chain evidence for operations.
    Broadcast,
    /// Create vaults; propose and sign configuration changes.
    Administer,
    /// Read everything, replay and export events, manage webhooks; also
    /// satisfies `Read`.
    Audit,
    /// Post signed journal corrections.
    Reconcile,
    /// Freeze vaults and propose key ceremonies.
    Recover,
    /// Name a signed-in team member as an intent's proposer instead of this
    /// credential. Only a gateway that authenticates its own members, such
    /// as the console, holds it, and only beside `Propose`. The authority
    /// then refuses that member's own approval by person id, so a member who
    /// proposed cannot approve. Grants no route by itself.
    ///
    /// Verify: `cargo test -p oic-service-api --test http_flow proposer_is_the_credential_unless_it_proposes_for_members`.
    ProposeForMembers,
    /// Enroll super wallet users and run their lifecycle (`/v1/users*`
    /// writes, `GET /v1/user-networks/{key}`), held on every vault, without
    /// `administer`'s configuration powers. Give it to a console's server
    /// bridge. `administer` also satisfies it.
    ///
    /// Verify: `cargo test -p oic-service-api --test http_flow manage_users`
    ManageUsers,
}

impl Scope {
    /// Whether holding `self` satisfies a route that requires `required`:
    /// itself, plus `audit` satisfies `read`, `submit` satisfies
    /// `broadcast` (a submitter may poll what it submitted), and
    /// `administer` satisfies `manage_users`.
    pub fn grants(self, required: Scope) -> bool {
        self == required
            || matches!((self, required), (Scope::Audit, Scope::Read) | (Scope::Submit, Scope::Broadcast) | (Scope::Administer, Scope::ManageUsers))
    }
}

/// Store only a SHA-256 digest of a randomly generated bearer token. Token
/// provisioning/offboarding is domain-local, not an unauthenticated route.
#[derive(Clone)]
///
/// Put one per caller in [`Api::credentials`]; [`Api::authenticate`] matches
/// the presented bearer by digest and [`Api::authorize`] checks vault and
/// scope on every call.
pub struct ApiCredential {
    /// SHA-256 of the bearer token.
    pub token_hash: Hash32,
    /// Stable id recorded as proposer/actor.
    pub credential_id: CredentialId,
    /// Vaults this credential covers (more via [`Api::provision_vault`]).
    pub vaults: Vec<VaultId>,
    /// Capabilities it holds on those vaults.
    pub scopes: Vec<Scope>,
}

/// Trusted deployment catalog, not caller-supplied builder inputs. Destinations
/// and active policy still require their normal administrative signatures.
#[derive(Default)]
///
/// Fill it at startup from enrolled configuration; the API builds every
/// candidate only from these objects, never from request bodies.
pub struct Catalog {
    /// Vaults by id.
    pub vaults: BTreeMap<VaultId, Vault>,
    /// Chain wallets by id.
    pub wallets: BTreeMap<ChainWalletId, ChainWallet>,
    /// Key descriptors by id.
    pub keys: BTreeMap<KeyId, KeyDescriptor>,
    /// Registry assets by id.
    pub assets: BTreeMap<AssetId, Asset>,
    /// Destinations by id and version.
    pub destinations: BTreeMap<(DestinationId, u32), CounterpartyDestination>,
    /// Chain profiles by id.
    pub profiles: BTreeMap<ChainProfileId, ChainProfile>,
    /// Pinned adapters by id.
    pub adapters: BTreeMap<AdapterId, Arc<dyn ChainAdapter>>,
    /// Evidence source per chain profile (see `oic_service_builder`).
    pub evidence: BTreeMap<ChainProfileId, Arc<dyn EvidenceSource>>,
    /// Signing participant set per key, in envelope order.
    pub participants: BTreeMap<KeyId, Vec<ParticipantId>>,
    /// Networks whose assets have real value. Policy proposals covering
    /// their assets must meet `oic_policy_kernel::mainnet_floor_violations`;
    /// the stack fills it only for a mainnet install.
    pub mainnet_networks: std::collections::BTreeSet<NetworkId>,
}

/// Where an intent is in dispatch, as stored in its [`IntentRecord`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DispatchState {
    /// Built and accepting approvals; not yet submitted.
    Ready,
    /// `submit` claimed it and the coordinator may be signing. Another
    /// `submit` returns `IssuanceUncertain` instead of signing again.
    Dispatching,
    /// Signed; `issuance` holds the signed transaction.
    Signed,
    /// Cancelled before dispatch. After signing, cancel is only a request the
    /// broadcaster records (see [`Api::cancel`]).
    Cancelled,
}

/// The API's stored view of one intent: what `GET /v1/intents/{id}` returns.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntentRecord {
    /// The intent as created.
    pub intent: Intent,
    /// The candidate built for it, with its approval package.
    pub built: BuiltCandidate,
    /// Verified grants recorded so far.
    pub approvals: Vec<ApprovalGrant>,
    /// Dispatch progress.
    pub dispatch: DispatchState,
    /// The coordinator's issuance once signed.
    pub issuance: Option<Issuance>,
    /// The last dispatch error saved, if any.
    pub last_error: Option<OicError>,
}

/// The API service: every route handler calls one of its methods.
///
/// Construct it with a struct literal (see `tests/http_flow.rs` or
/// `oic-service-local-stack`), wrap it in an `Arc`, and pass it to
/// [`router`].
pub struct Api<S: AuthorityStore> {
    /// Intent records, configuration proposals, vault grants and webhook
    /// subscriptions (SQLite).
    pub store: Arc<ApiStore>,
    /// Signs authorized jobs; also exposes the authority.
    pub coordinator: Arc<Coordinator<S>>,
    /// Submits signed transactions and polls chain evidence.
    pub broadcaster: Arc<Broadcaster<S>>,
    /// Event log, balances and journal.
    pub reconciler: Arc<Reconciler>,
    /// Trusted builder inputs.
    pub catalog: Catalog,
    /// The bearer credential roster.
    pub credentials: Vec<ApiCredential>,
    /// Enrolled approver credentials grants are verified against.
    pub approvers: Vec<ApproverCredential>,
    /// Time source for freshness and events.
    pub clock: Arc<dyn Clock>,
    /// Super wallet users and the relay to their devices; `None` refuses
    /// every `/v1/users` route (`UnsupportedCapability`). Give the same desk
    /// to the coordinator with `SigningCoordinator::with_user_endpoints`.
    pub users: Option<Arc<UserDesk>>,
    /// Token facts and chain balances per network, for
    /// `POST /v1/assets/lookup`, asset proposals and
    /// `GET /v1/wallets/{id}/chain-balances`; a network without one answers
    /// `UnsupportedCapability`. See `assets.rs`.
    pub tokens: BTreeMap<NetworkId, Arc<dyn TokenDirectory>>,
    /// Screening providers and co-signer callbacks (see [`PreSignChecks`]).
    /// `PreSignChecks::default()` configures none, so a screened vault or a
    /// rule with a co-signer fails closed.
    pub checks: PreSignChecks,
    /// Opens the signer-core ceremony an active recovery-ceremony proposal
    /// authorizes (see [`RecoveryCeremony`]); `None` leaves the ceremony to
    /// separately provisioned tooling.
    pub ceremonies: Option<Arc<dyn CeremonyRunner>>,
}

/// Construct a not-found error for an absent catalog or operation record.
fn missing(what: &str) -> OicError {
    OicError::new(ErrorCode::NotFound, what)
}

impl<S: AuthorityStore> Api<S> {
    /// Resolve a bearer token against the configured credential digests.
    /// Returns `ScopeMismatch` if no credential matches; vault and permission
    /// checks are performed separately by `authorize`.
    pub fn authenticate(&self, token: &str) -> OicResult<ApiCredential> {
        let hash = sha256(token.as_bytes());
        self.credentials
            .iter()
            .find(|c| c.token_hash == hash)
            .cloned()
            .ok_or_else(|| OicError::scope("invalid API credential"))
    }

    /// Check the active credential roster for the requested vault and permission.
    /// A credential covers a vault listed in its `vaults` or granted with
    /// [`Self::provision_vault`]. Returns `ScopeMismatch` if the store and
    /// authority scopes differ or the credential no longer has access.
    /// Retained copies of a credential do not preserve access after removal
    /// from the roster.
    pub fn authorize(
        &self,
        principal: &ApiCredential,
        vault: &VaultId,
        scope: Scope,
    ) -> OicResult<()> {
        let config = self.coordinator.authority().config();
        self.store
            .check_scope(&config.institution_id, &config.environment_id)?;
        // Recheck the active roster instead of trusting a previously cloned
        // principal if an application retains it across credential rotation.
        let Some(c) = self.credentials.iter().find(|c| {
            c.token_hash == principal.token_hash
                && c.credential_id == principal.credential_id
                && c.scopes.iter().any(|s| s.grants(scope))
        }) else {
            return Err(OicError::scope(
                "credential lacks the requested vault/scope",
            ));
        };
        if !c.vaults.contains(vault) && !self.store.has_vault_grant(&c.credential_id, vault)? {
            return Err(OicError::scope(
                "credential lacks the requested vault/scope",
            ));
        }
        Ok(())
    }

    /// Extend a rostered credential to one more vault, with the scopes it
    /// already holds, and persist the grant in the API store.
    ///
    /// How to use: this is domain-local credential provisioning, deliberately
    /// not an HTTP route of this crate. A deployment calls it from its own
    /// provisioning path before `POST /v1/vaults` for that vault id (which
    /// requires `administer` on the new id), as `oic-service-local-stack`'s
    /// `POST /local/v1/vaults` does. Repeating a grant is a no-op. Returns
    /// `NotFound` for a credential id absent from the roster and
    /// `InvalidRequest` for an invalid vault id. Removing the credential from
    /// the roster removes its grants' effect.
    pub fn provision_vault(&self, credential_id: &CredentialId, vault: &VaultId) -> OicResult<()> {
        if !self.credentials.iter().any(|c| &c.credential_id == credential_id) {
            return Err(missing("credential"));
        }
        if VaultId::new(vault.to_string()).is_none() {
            return Err(OicError::invalid_request("vault id"));
        }
        self.store.grant_vault(credential_id, vault)
    }

    /// Return a stored intent after checking access to its vault for `scope`.
    /// Propagates store errors, including `NotFound` and `RecoveryRequired` for
    /// corrupt records, and authorization errors.
    pub fn get(
        &self,
        principal: &ApiCredential,
        id: &IntentId,
        scope: Scope,
    ) -> OicResult<IntentRecord> {
        let record = self.store.get(id)?;
        self.authorize(principal, &record.intent.vault_id, scope)?;
        Ok(record)
    }

    /// Build and persist an intent, register it with the authority, and publish
    /// its current operation state. Requires propose access to the intent's vault.
    ///
    /// `idempotency_key` must contain 1 through 128 bytes and is scoped to the
    /// institution and create route. Repeating the same intent returns its stored
    /// candidate; conflicting intent or idempotency bindings fail. Invalid scope,
    /// version, proposer, or request fields are rejected before building.
    /// Builder, authority, storage, and event publication errors propagate; an
    /// error can occur after the intent has been registered or persisted.
    pub fn create(
        &self,
        principal: &ApiCredential,
        intent: Intent,
        idempotency_key: &str,
    ) -> OicResult<IntentRecord> {
        self.authorize(principal, &intent.vault_id, Scope::Propose)?;
        // Naming someone else as proposer needs `propose_for_members` in the
        // active roster, not only in a retained copy of the principal.
        let names_other = intent.proposer_credential_id != principal.credential_id;
        let may_name_other = names_other && self.authorize(principal, &intent.vault_id, Scope::ProposeForMembers).is_ok();
        let authority = self.coordinator.authority();
        if intent.schema_version != 1
            || IntentId::new(intent.intent_id.to_string()).is_none()
            || intent.institution_id != authority.config().institution_id
            || intent.environment_id != authority.config().environment_id
            || (names_other && !may_name_other)
            || intent.external_reference.trim().is_empty()
            || idempotency_key.is_empty()
            || idempotency_key.len() > 128
        {
            return Err(OicError::invalid_request(
                "intent scope, version, proposer, external reference, or idempotency key",
            ));
        }
        let key = IdempotencyKey {
            institution_id: intent.institution_id.clone(),
            route: "POST /v1/intents".into(),
            key: idempotency_key.into(),
        };
        match self.store.get(&intent.intent_id) {
            Ok(existing) => {
                authority.register_intent(&intent, intent_hash(&intent)?, key)?;
                if existing.intent != intent {
                    return Err(OicError::new(
                        ErrorCode::Conflict,
                        "immutable intent differs",
                    ));
                }
                self.publish_operation(&existing)?;
                // A replay reports the same screening result as the first
                // create, and retries a screening that did not complete.
                self.screen(&existing)?;
                return Ok(existing);
            }
            Err(e) if e.code == ErrorCode::NotFound => (),
            Err(e) => return Err(e),
        }
        let built = self.build(&intent)?;
        authority.register_intent(&intent, intent_hash(&intent)?, key)?;
        let record = self.store.insert(&IntentRecord {
            intent,
            built,
            approvals: vec![],
            dispatch: DispatchState::Ready,
            issuance: None,
            last_error: None,
        })?;
        self.publish_operation(&record)?;
        // Pre-sign screening; a refusal is recorded at the authority and
        // returned, and the stored intent can then never be approved.
        self.screen(&record)?;
        Ok(record)
    }

    /// Return the broadcaster's stored lifecycle when present, otherwise the
    /// authority's lifecycle. Authority lookup and submission-store errors
    /// propagate; an absent broadcaster record is the only fallback.
    pub fn lifecycle(&self, family: &OperationFamilyId) -> OicResult<LifecycleState> {
        let authorized = self.coordinator.authority().family(family)?.lifecycle;
        Ok(self
            .broadcaster
            .record(family)?
            .map(|s| s.lifecycle)
            .unwrap_or(authorized))
    }

    /// Publish the current operation lifecycle with any stored transaction ID.
    /// Lifecycle lookup and reconciler errors propagate. An unchanged observation
    /// is deduplicated by the reconciler.
    pub fn publish_operation(&self, record: &IntentRecord) -> OicResult<()> {
        let family = &record.built.candidate.operation_family_id;
        let state = self.lifecycle(family)?;
        self.reconciler.record_operation_state(
            &record.intent,
            &record.built.candidate,
            state,
            record
                .issuance
                .as_ref()
                .map(|i| i.signed.signed.chain_tx_id.clone()),
            self.clock.now(),
        )
    }

    /// Build the first candidate from the trusted catalog, active policy, and
    /// latest source evidence. Missing configuration returns `NotFound`;
    /// authority reads, evidence collection, and builder errors propagate.
    fn build(&self, intent: &Intent) -> OicResult<BuiltCandidate> {
        let c = &self.catalog;
        let IntentOperation::AssetTransfer {
            asset_id,
            destination_id,
            destination_version,
            amount_base_units,
        } = &intent.operation;
        let (wallet, key) = self.wallet(&intent.chain_wallet_id)?;
        if !wallet.active || wallet.vault_id != intent.vault_id {
            return Err(OicError::policy_denied(
                "wallet is not an active wallet of this vault; an enrolled wallet activates only after its configuration proposal",
            ));
        }
        let wallet = &wallet;
        let profile = c
            .profiles
            .get(&intent.chain_profile_id)
            .ok_or_else(|| missing("profile"))?;
        let asset = &self.asset(asset_id)?;
        let versions = self.destination_versions(destination_id)?;
        let destination = versions
            .iter()
            .find(|d| d.version == *destination_version)
            .ok_or_else(|| missing("destination version"))?;
        // Fail closed on superseded destinations: an older admin-signed
        // version (for example a replaced address) must not stay proposable
        // once a newer version is enrolled.
        let newest = versions.last().map_or(*destination_version, |d| d.version);
        if *destination_version < newest {
            return Err(OicError::policy_denied(format!(
                "destination {destination_id:?} version {destination_version} is superseded by enrolled version {newest}; propose against the current version"
            )));
        }
        let policy = self
            .coordinator
            .authority()
            .store()
            .read(|s| s.policy.clone())?
            .ok_or_else(|| missing("active policy"))?;
        let evidence = c
            .evidence
            .get(&intent.chain_profile_id)
            .ok_or_else(|| missing("evidence source"))?
            .evidence(&EvidenceRequest {
                profile: profile.clone(),
                wallet: wallet.clone(),
                asset: asset.clone(),
                destination: destination.clone(),
                commitment: EvidenceCommitment::Latest,
                amount_base_units: *amount_base_units,
                lookup_tables: vec![],
            })?;
        let family = oic_authorization_state::family_id_for(&intent.intent_id)?;
        builder::build(
            c.adapters
                .get(&profile.adapter_id)
                .ok_or_else(|| missing("adapter"))?
                .as_ref(),
            &BuildInputs {
                intent: intent.clone(),
                vault: self.vault(&intent.vault_id)?,
                wallet: wallet.clone(),
                key,
                asset: asset.clone(),
                destination: destination.clone(),
                profile: profile.clone(),
                policy,
                evidence,
                candidate_id: CandidateId::unchecked(format!("api-{}", family)),
                candidate_revision: 1,
                operation_family_id: family,
                built_at: self.clock.now(),
            },
        )
    }

    /// Verify and store a grant belonging to this principal and immutable intent.
    /// Requires approve access and a ready intent. An identical grant ID and body
    /// returns the current record; reusing the ID with different content returns
    /// `Conflict`. Invalid binding, grant verification, grant-count limits, and
    /// concurrent updates fail without adding the grant; store errors propagate.
    pub fn approve(
        &self,
        principal: &ApiCredential,
        id: &IntentId,
        grant: ApprovalGrant,
    ) -> OicResult<IntentRecord> {
        let old = self.get(principal, id, Scope::Approve)?;
        if old.dispatch != DispatchState::Ready {
            return Err(OicError::resource_conflict(
                "intent is no longer accepting approvals",
            ));
        }
        if grant.body.approver_credential_id != principal.credential_id
            || grant.body.intent_id != *id
            || grant.body.intent_hash != intent_hash(&old.intent)?
            || grant.body.institution_id != old.intent.institution_id
            || grant.body.environment_id != old.intent.environment_id
            || grant.body.vault_id != old.intent.vault_id
        {
            return Err(OicError::scope(
                "grant does not belong to this approver and intent",
            ));
        }
        self.record_grant(old, grant)
    }

    /// Verify `grant` against enrollment, record it at the authority (ordered
    /// approvals) and in the API store. Shared by human approvals and the
    /// co-signer callback; the caller checks who may submit the grant.
    pub(crate) fn record_grant(&self, old: IntentRecord, grant: ApprovalGrant) -> OicResult<IntentRecord> {
        let id = &old.intent.intent_id;
        if old.dispatch != DispatchState::Ready {
            return Err(OicError::resource_conflict(
                "intent is no longer accepting approvals",
            ));
        }
        if grant.body.intent_id != *id
            || grant.body.intent_hash != intent_hash(&old.intent)?
            || grant.body.institution_id != old.intent.institution_id
            || grant.body.environment_id != old.intent.environment_id
            || grant.body.vault_id != old.intent.vault_id
        {
            return Err(OicError::scope("grant does not belong to this intent"));
        }
        let authority = self.coordinator.authority();
        let enrolled = authority.approval_credentials()?;
        verify_grant(
            &grant,
            enrolled.as_deref().unwrap_or(&self.approvers),
            self.clock.now(),
        )?;
        let existing = old
            .approvals
            .iter()
            .find(|g| g.body.grant_id == grant.body.grant_id);
        if existing.is_some_and(|g| g != &grant) {
            return Err(OicError::new(ErrorCode::Conflict, "grant id reused"));
        }
        if existing.is_none() && old.approvals.len() >= oic_policy_kernel::MAX_GRANTS {
            return Err(OicError::invalid_request("approval grant limit reached"));
        }
        if enrolled.is_some() {
            let recorded = authority.recorded_approvals(id)?;
            match recorded
                .iter()
                .find(|r| r.grant.body.approver_credential_id == grant.body.approver_credential_id)
            {
                Some(record) if record.grant != grant => {
                    return Err(OicError::new(
                        ErrorCode::Conflict,
                        "credential already approved this intent",
                    ))
                }
                Some(_) => {} // Recover a lost API-store ACK without replaying the mutation.
                None => {
                    authority.approve(&old.intent, grant.clone())?;
                }
            }
        }
        if existing.is_some() {
            return Ok(old);
        }
        let mut new = old.clone();
        new.approvals.push(grant);
        self.store.replace(&old, &new)?;
        Ok(new)
    }

    /// Evaluate approvals and policy, durably mark dispatch, obtain issuance,
    /// and persist the signed result before attempting broadcast.
    ///
    /// Requires submit access. A stored issuance is retried using its exact signed
    /// bytes. Cancelled intents return `ResourceConflict`; dispatch without a
    /// stored issuance returns `IssuanceUncertain`. Missing approvals return
    /// `ApprovalRequired`, and a denied evaluation returns `PolicyDenied`.
    ///
    /// Success returns the persisted intent record after a recorded broadcast
    /// attempt; it does not imply acknowledgment or finality. The broadcaster
    /// records chain-client errors in submission evidence rather than returning
    /// them. Authority, evaluation, coordinator, storage, and reconciler errors
    /// propagate. A coordinator error is saved when possible, and dispatch remains
    /// marked; later errors can also occur after signatures or a broadcast exist.
    pub fn submit(&self, principal: &ApiCredential, id: &IntentId) -> OicResult<IntentRecord> {
        let old = self.get(principal, id, Scope::Submit)?;
        let family = old.built.candidate.operation_family_id.clone();
        if let Some(issuance) = &old.issuance {
            let signed = &issuance.signed;
            // Lost HTTP ACK: only the same signed bytes can be submitted again.
            self.reconciler
                .link_operation(signed.signed.chain_tx_id.clone(), family.clone())?;
            self.broadcaster.submit(
                &family,
                &old.built.candidate,
                signed,
                &old.intent.chain_profile_id,
            )?;
            self.publish_operation(&old)?;
            return Ok(old);
        }
        if old.dispatch == DispatchState::Cancelled {
            return Err(OicError::resource_conflict(
                "intent was cancelled before dispatch",
            ));
        }
        if old.dispatch != DispatchState::Ready {
            return Err(OicError::new(
                ErrorCode::IssuanceUncertain,
                "dispatch may have reached signers; inspect the operation, do not create a replacement payment",
            ));
        }
        let authority = self.coordinator.authority();
        let evaluate = |record: &IntentRecord| -> OicResult<builder::Evaluation> {
            let policy = &record.built.package.policy;
            let claims = &record.built.verified.claims;
            let assets: Vec<_> = claims.asset_outflows.iter().map(|o| o.asset_id.clone()).collect();
            let mut fee_networks: Vec<_> = claims
                .native_fees
                .iter()
                .map(|f| f.network_id.clone())
                .chain([record.built.package.asset.network_id.clone()])
                .collect();
            fee_networks.sort();
            fee_networks.dedup();
            let exposure = authority.policy_exposure_view(&record.intent.vault_id, policy, &assets, &fee_networks, self.clock.now())?;
            let enrolled = authority.approval_credentials()?;
            builder::evaluate(
                &record.built,
                policy,
                authority.current_policy()?.0,
                &record.approvals,
                enrolled.as_deref().unwrap_or(&self.approvers),
                &exposure,
                self.clock.now(),
            )
        };
        let mut old = old;
        let mut evaluation = evaluate(&old)?;
        // A rule's co-signer is asked only once the human quorum is complete
        // and its grant is all that is missing; without that grant the
        // kernel, the authority and every signer refuse.
        if let oic_policy_kernel::Decision::RequireApprovals { reasons, .. } = &evaluation.decision {
            if reasons.contains(&oic_policy_kernel::ReasonCode::CosignerApprovalMissing)
                && !reasons.contains(&oic_policy_kernel::ReasonCode::InsufficientApprovals)
            {
                old = self.cosign(old)?;
                evaluation = evaluate(&old)?;
            }
        }
        let policy = &old.built.package.policy;
        match &evaluation.decision {
            oic_policy_kernel::Decision::Allow { .. } => (),
            oic_policy_kernel::Decision::RequireApprovals { .. } => {
                return Err(OicError::new(
                    ErrorCode::ApprovalRequired,
                    "approval quorum incomplete",
                ));
            }
            oic_policy_kernel::Decision::Deny { reasons } => {
                let mut detail = format!("{reasons:?}");
                if reasons
                    .iter()
                    .any(|r| matches!(r, oic_policy_kernel::ReasonCode::EvidenceStale))
                {
                    detail.push_str(
                        "; stale evidence cannot be refreshed: create a new intent, then approve and submit within the evidence window",
                    );
                }
                if reasons
                    .iter()
                    .any(|r| matches!(r, oic_policy_kernel::ReasonCode::EvidenceFromFuture))
                {
                    detail.push_str(
                        "; evidence is timestamped in the future: check the evaluation clock against the evidence observed_at timestamp",
                    );
                }
                return Err(OicError::policy_denied(detail));
            }
        }
        let participants = self.participants(&old.built.package.key)?;
        let profile = self
            .catalog
            .profiles
            .get(&old.intent.chain_profile_id)
            .ok_or_else(|| missing("profile"))?
            .clone();
        let mut pending = old.clone();
        pending.dispatch = DispatchState::Dispatching;
        self.store.replace(&old, &pending)?;
        let issuance = match self.coordinator.execute(SigningJob {
            built: old.built.clone(),
            profile,
            policy: policy.clone(),
            grants: old.approvals.clone(),
            evaluation,
            participant_set: participants,
            issuance_deadline: UnixSeconds(
                self.clock
                    .now()
                    .0
                    .checked_add(60)
                    .ok_or_else(|| OicError::invalid_request("clock overflow"))?,
            ),
        }) {
            Ok(issuance) => issuance,
            Err(e) => {
                let mut failed = pending.clone();
                failed.last_error = Some(e.clone());
                self.store.replace(&pending, &failed)?;
                return Err(e);
            }
        };
        let mut signed = pending.clone();
        signed.issuance = Some(issuance.clone());
        signed.dispatch = DispatchState::Signed;
        self.store.replace(&pending, &signed)?;
        self.reconciler
            .link_operation(issuance.signed.signed.chain_tx_id.clone(), family.clone())?;
        self.broadcaster.submit(
            &family,
            &signed.built.candidate,
            &issuance.signed,
            &signed.intent.chain_profile_id,
        )?;
        self.publish_operation(&signed)?;
        Ok(signed)
    }

    /// Cancel an intent, requiring propose access (RFC 0001 §12.2).
    ///
    /// Before dispatch this is an internal transition: the record becomes
    /// `Cancelled` and is returned; repeating it returns the same record.
    ///
    /// After a signature exists (`Signed`), cancel is only a request: the
    /// broadcaster durably records it (`Broadcaster::request_cancel`, shown as
    /// `submission.cancel_requested_at` on `GET /v1/operations/{id}`) and from
    /// then on refuses rebroadcasts and replacement candidates, but the signed
    /// bytes may still execute and the exposure stays reserved until chain
    /// evidence resolves the operation. The call therefore still returns
    /// `IssuanceUncertain`, never a promise that money cannot move. While
    /// dispatch is in flight without a stored issuance it also returns
    /// `IssuanceUncertain` and records nothing. Concurrent updates and store
    /// or access errors propagate.
    pub fn cancel(&self, principal: &ApiCredential, id: &IntentId) -> OicResult<IntentRecord> {
        let old = self.get(principal, id, Scope::Propose)?;
        if old.dispatch == DispatchState::Cancelled {
            return Ok(old);
        }
        if old.issuance.is_some() {
            self.broadcaster.request_cancel(&old.built.candidate.operation_family_id)?;
            return Err(OicError::new(
                ErrorCode::IssuanceUncertain,
                "cancellation requested: no further broadcast or replacement, but the signed transaction may still execute; follow the operation for the outcome",
            ));
        }
        if old.dispatch != DispatchState::Ready {
            return Err(OicError::new(
                ErrorCode::IssuanceUncertain,
                "cannot cancel after dispatch; native authority may already exist",
            ));
        }
        let mut new = old.clone();
        new.dispatch = DispatchState::Cancelled;
        self.store.replace(&old, &new)?;
        Ok(new)
    }
}
