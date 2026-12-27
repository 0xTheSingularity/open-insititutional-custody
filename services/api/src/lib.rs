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
mod credentials;
mod admin_roster;
mod reanchor;
mod governance;
mod http;
mod signer_trust;
mod signers;
mod store;
mod users;
mod webhooks;
pub use admin_roster::*;
pub use reanchor::*;
pub use assets::*;
pub use checks::*;
pub use credentials::*;
pub use governance::*;
pub use signer_trust::*;
pub use signers::*;
pub use users::*;
pub use http::router;
pub use store::{ApiStore, SEALED_BODY_PURPOSE};
pub(crate) use store::Guard;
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
    /// Cancelled: before dispatch nothing was signed; after a signature
    /// (`issuance` or `superseded` is set) cancel is only a request the
    /// broadcaster records, and the signed bytes may still execute (see
    /// [`Api::cancel`]).
    Cancelled,
}

/// How long after `created_at` a bounded-direct-transfer intent may be
/// approved and submitted: one day.
pub const BOUNDED_INTENT_SECONDS: u64 = 24 * 60 * 60;
/// How far a proposer's clock may run ahead of this service.
const CLOCK_SKEW_SECONDS: u64 = 60;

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
    /// Earlier candidates of this intent that were signed and then replaced
    /// by [`Api::replace`], oldest first. Each one's signed bytes may still
    /// execute, so the broadcaster keeps watching them and the operation's
    /// exposure stays reserved until chain evidence settles one candidate.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub superseded: Vec<ReplacedCandidate>,
}

/// A signed candidate of an intent that a higher-fee replacement followed
/// (RFC 0001 §9.4). Kept in [`IntentRecord::superseded`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplacedCandidate {
    /// The candidate as built and approved.
    pub built: BuiltCandidate,
    /// The grants that approved it.
    pub approvals: Vec<ApprovalGrant>,
    /// Its issuance; the signed transaction may still execute.
    pub issuance: Issuance,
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
    /// The signers this deployment runs, as their domains report them, for
    /// `GET /v1/signers`, halt-aware participant selection and recovery
    /// drills; `None` answers those routes `UnsupportedCapability` and
    /// selects participants without halt state (see `signers.rs`).
    pub signer_domains: Option<Arc<dyn SignerDomains>>,
    /// Chain profiles whose scan an administrator-signed re-anchor can move
    /// (see `reanchor.rs`); other profiles refuse it.
    pub scan_movers: BTreeMap<ChainProfileId, Arc<dyn ScanMover>>,
    /// Holds a source wallet from its native-funds check until the signing
    /// job has reserved, so two submits in this process cannot both pass
    /// the check on the same balance. Start with `Default::default()`.
    pub wallet_locks: WalletLocks,
}

/// One lock per source wallet (see [`Api::wallet_locks`]). It serializes
/// submits within one API process; API processes sharing an authority do
/// not see each other's locks.
#[derive(Default)]
pub struct WalletLocks(std::sync::Mutex<BTreeMap<ChainWalletId, Arc<std::sync::Mutex<()>>>>);

impl WalletLocks {
    fn get(&self, wallet: &ChainWalletId) -> OicResult<Arc<std::sync::Mutex<()>>> {
        let mut locks = self.0.lock().map_err(|_| OicError::internal("wallet lock table poisoned"))?;
        Ok(locks.entry(wallet.clone()).or_default().clone())
    }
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
        self.credential(&hash)?.ok_or_else(|| OicError::scope("invalid API credential"))
    }

    /// The rostered credential with this token digest, else a governed one
    /// that is active and unexpired now (see `credentials.rs`).
    pub(crate) fn credential(&self, token_hash: &Hash32) -> OicResult<Option<ApiCredential>> {
        if let Some(c) = self.credentials.iter().find(|c| &c.token_hash == token_hash) {
            return Ok(Some(c.clone()));
        }
        self.governed_credential(token_hash)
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
        // A governed credential is rechecked too, so its revocation or
        // expiry takes effect on the next call.
        let Some(c) = self.credential(&principal.token_hash)?.filter(|c| {
            c.credential_id == principal.credential_id
                && c.scopes.iter().any(|s| s.grants(scope))
        }) else {
            return Err(OicError::scope(
                "credential lacks the requested vault/scope",
            ));
        };
        // Grants extend rostered credentials only (`provision_vault`): a
        // governed credential holds exactly its enrolled vaults, so one that
        // reuses a retired roster id inherits none of that id's grants.
        let rostered = self.credentials.iter().any(|r| r.credential_id == c.credential_id && r.token_hash == c.token_hash);
        if !c.vaults.contains(vault) && !(rostered && self.store.has_vault_grant(&c.credential_id, vault)?) {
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
        // The payment window counts from `created_at`, so a proposer must not
        // be able to postdate it.
        if intent.constraints.approval_mode == ApprovalMode::BoundedDirectTransfer
            && intent.created_at.0 > self.clock.now().0.saturating_add(CLOCK_SKEW_SECONDS)
        {
            return Err(OicError::invalid_request("created_at is in the future"));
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
            superseded: vec![],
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
    /// Once the broadcaster has a record, the event names its current
    /// candidate and transaction, which after a replacement is whichever
    /// candidate the chain included. Lifecycle lookup and reconciler errors
    /// propagate. An unchanged observation is deduplicated by the reconciler.
    pub fn publish_operation(&self, record: &IntentRecord) -> OicResult<()> {
        let family = &record.built.candidate.operation_family_id;
        // State, candidate and transaction come from one record, so an event
        // never pairs a lifecycle with a candidate it was not observed for.
        let (state, candidate, tx) = match self.broadcaster.record(family)? {
            Some(s) => (s.lifecycle, s.candidate, Some(s.signed.chain_tx_id)),
            None => (
                self.lifecycle(family)?,
                record.built.candidate.clone(),
                record.issuance.as_ref().map(|i| i.signed.signed.chain_tx_id.clone()),
            ),
        };
        self.reconciler
            .record_operation_state(&record.intent, &candidate, state, tx, self.clock.now())
    }

    /// The record with a transaction fresh enough to approve and submit.
    ///
    /// Approvers of a bounded-direct-transfer intent sign the payment
    /// (recipient, amount, fee cap), not one transaction, so while nothing was
    /// signed a candidate past half its evidence window is rebuilt from fresh
    /// evidence at the next revision and the recorded approvals keep counting.
    /// Every other record, and one past [`BOUNDED_INTENT_SECONDS`], is
    /// returned as stored. Test:
    /// `bounded_transfer_stays_payable_for_a_day_and_then_expires`.
    pub fn freshen(&self, old: IntentRecord) -> OicResult<IntentRecord> {
        let evidence = &old.built.package.evidence;
        let max_age = old.built.package.policy.max_evidence_age_seconds.min(evidence.max_staleness_seconds);
        if old.intent.constraints.approval_mode != ApprovalMode::BoundedDirectTransfer
            || old.dispatch != DispatchState::Ready
            || old.issuance.is_some()
            || !old.superseded.is_empty()
            || self.bounded_expired(&old.intent)
            || self.clock.now().0.saturating_sub(evidence.observed_at.0) <= max_age / 2
        {
            return Ok(old);
        }
        let family = &old.built.candidate.operation_family_id;
        let revision = old
            .built
            .candidate
            .candidate_revision
            .checked_add(1)
            .ok_or_else(|| OicError::invalid_request("candidate revision overflow"))?;
        let (adapter, inputs) =
            self.build_inputs(&old.intent, CandidateId::unchecked(format!("api-{family}-r{revision}")), revision, &[], false)?;
        let mut new = old.clone();
        new.built = builder::build(adapter.as_ref(), &inputs)?;
        self.store.replace(&old, &new)?;
        Ok(new)
    }

    fn bounded_expired(&self, intent: &Intent) -> bool {
        intent.constraints.approval_mode == ApprovalMode::BoundedDirectTransfer
            && self.clock.now().0.saturating_sub(intent.created_at.0) >= BOUNDED_INTENT_SECONDS
    }

    /// Refuse a bounded transfer nobody signed within its day.
    fn check_bounded_window(&self, record: &IntentRecord) -> OicResult<()> {
        if record.dispatch == DispatchState::Ready && record.superseded.is_empty() && self.bounded_expired(&record.intent) {
            return Err(OicError::policy_denied("this transfer expired 24 hours after it was created; create a new one"));
        }
        Ok(())
    }

    /// Build the first candidate from the trusted catalog, active policy, and
    /// latest source evidence. Missing configuration returns `NotFound`;
    /// authority reads, evidence collection, and builder errors propagate.
    fn build(&self, intent: &Intent) -> OicResult<BuiltCandidate> {
        let family = oic_authorization_state::family_id_for(&intent.intent_id)?;
        let (adapter, inputs) = self.build_inputs(intent, CandidateId::unchecked(format!("api-{family}")), 1, &[], false)?;
        builder::build(adapter.as_ref(), &inputs)
    }

    /// The builder inputs for one candidate of `intent`: trusted catalog
    /// objects, the active policy and fresh latest evidence (for the
    /// cancellation transaction instead of the transfer when
    /// `cancellation`), with the pinned adapter of the intent's chain
    /// profile. `replaced` names the native resources of the signed
    /// candidate a replacement or cancellation spends again, so the
    /// evidence still shows inputs a mempool transaction spends.
    fn build_inputs(
        &self,
        intent: &Intent,
        candidate_id: CandidateId,
        candidate_revision: u32,
        replaced: &[NativeResource],
        cancellation: bool,
    ) -> OicResult<(Arc<dyn ChainAdapter>, BuildInputs)> {
        let c = &self.catalog;
        // A cancellation pays no one: it keeps the intent's historical
        // destination binding even after a newer version was enrolled.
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
        if *destination_version < newest && !cancellation {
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
                replaced: replaced.to_vec(),
                cancellation,
            })?;
        let family = oic_authorization_state::family_id_for(&intent.intent_id)?;
        let adapter = c
            .adapters
            .get(&profile.adapter_id)
            .ok_or_else(|| missing("adapter"))?
            .clone();
        Ok((
            adapter,
            BuildInputs {
                intent: intent.clone(),
                vault: self.vault(&intent.vault_id)?,
                wallet: wallet.clone(),
                key,
                asset: asset.clone(),
                destination: destination.clone(),
                profile: profile.clone(),
                policy,
                evidence,
                candidate_id,
                candidate_revision,
                operation_family_id: family,
                built_at: self.clock.now(),
            },
        ))
    }

    /// Verify and store a grant for this immutable intent. A software-key grant
    /// must belong to this principal. A passkey grant may be relayed by any
    /// principal with approve access, because several people share the approver
    /// page: the enrolled passkey's own signature names who approved.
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
        self.check_bounded_window(&old)?;
        let relayed = grant.signature.scheme == oic_domain_types::SchemeId::WebAuthnEs256;
        if (grant.body.approver_credential_id != principal.credential_id && !relayed)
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
            // Recover a lost API-store ACK without replaying the mutation. A
            // different grant from the same credential is the authority's
            // call: it accepts an exact grant for a replacement revision and
            // refuses anything else with `Conflict`.
            if !recorded.iter().any(|r| r.grant == grant) {
                authority.approve(&old.intent, grant.clone())?;
            }
        }
        if existing.is_some() {
            return Ok(old);
        }
        let mut new = old.clone();
        // The authority keeps one grant per credential: a new grant from the
        // same credential took the place of its earlier one there (an exact
        // grant for a replacement revision), so it does here too.
        if enrolled.is_some() {
            new.approvals.retain(|g| g.body.approver_credential_id != grant.body.approver_credential_id);
        }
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
            self.broadcast(&old, signed)?;
            self.publish_operation(&old)?;
            return Ok(old);
        }
        if old.dispatch == DispatchState::Cancelled {
            if !old.superseded.is_empty() {
                return Err(OicError::new(ErrorCode::Conflict, "cancellation was requested for this operation; no replacement is signed"));
            }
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
        if !old.superseded.is_empty() {
            self.check_replaceable(&family, old.built.decoded.is_cancellation())?;
        }
        self.check_bounded_window(&old)?;
        let old = self.freshen(old)?;
        let authority = self.coordinator.authority();
        let evaluate = |record: &IntentRecord| -> OicResult<builder::Evaluation> {
            let policy = &record.built.package.policy;
            let claims = &record.built.verified.claims;
            // The intent's asset is always previewed: a cancellation moves
            // none, yet the kernel still checks the rule's rolling limits
            // for it.
            let mut assets: Vec<_> = claims
                .asset_outflows
                .iter()
                .map(|o| o.asset_id.clone())
                .chain([record.built.package.asset.asset_id.clone()])
                .collect();
            assets.sort();
            assets.dedup();
            let mut fee_networks: Vec<_> = claims
                .native_fees
                .iter()
                .map(|f| f.network_id.clone())
                .chain([record.built.package.asset.network_id.clone()])
                .collect();
            fee_networks.sort();
            fee_networks.dedup();
            // A replacement and the candidates it replaces are charged once,
            // so the preview leaves the family's own reservations out.
            let exposure = if record.superseded.is_empty() {
                authority.policy_exposure_view(&record.intent.vault_id, policy, &assets, &fee_networks, self.clock.now())?
            } else {
                authority.replacement_exposure_view(&record.intent.vault_id, policy, &assets, &fee_networks, &family, self.clock.now())?
            };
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
                    detail.push_str(if old.superseded.is_empty() {
                        "; stale evidence cannot be refreshed: create a new intent, then approve and submit within the evidence window"
                    } else {
                        "; the replacement's evidence is stale: call POST /v1/intents/{id}/replacement to rebuild it from fresh evidence, then approve and submit it again"
                    });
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
        // Held until the coordinator has reserved (or failed), so the funds
        // check and the reservation it guards are one step per wallet.
        let wallet_lock = self.wallet_locks.get(&old.intent.chain_wallet_id)?;
        let _wallet = wallet_lock.lock().map_err(|_| OicError::internal("wallet lock poisoned"))?;
        self.check_native_funds(&old)?;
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
        self.broadcast(&signed, &issuance.signed)?;
        self.publish_operation(&signed)?;
        Ok(signed)
    }

    /// Build a higher-fee replacement of a signed intent's candidate
    /// (RFC 0001 §9.4, §12.2), requiring propose access.
    ///
    /// How to use: call it when a signed transaction is stuck, then approve
    /// the returned record's new candidate (`GET /v1/intents/{id}/preview`
    /// shows its package) and `submit` it as for a first candidate. The
    /// builder makes the next revision from fresh evidence with the chain's
    /// same-resource replacement (`oic_service_builder::build_replacement`;
    /// EVM: same sender, nonce and transfer, fees raised; Bitcoin: the same
    /// inputs). The replacement is a new candidate with no approvals yet,
    /// and the policy is evaluated again at submit. An exact-candidate
    /// intent needs fresh exact grants for the new revision (an approver's
    /// grant for it takes the place of the earlier one at the authority, and
    /// a policy co-signer is asked again); a bounded-direct-transfer intent
    /// fills the same template, so approvers submit their bounded grant for
    /// it again and exact grants are refused. At submit the family is
    /// charged once at its largest claim. The signed
    /// candidate moves to [`IntentRecord::superseded`]; the broadcaster keeps
    /// watching it, because a replacement is no proof the original is
    /// invalidated, and the exposure stays reserved until chain evidence
    /// settles one candidate and invalidates the others.
    ///
    /// Repeating the call while the replacement awaits submit returns the
    /// same record until its evidence is too old for policy; then it builds
    /// the next revision from fresh evidence (fresh approval needed) and
    /// drops the stale one, which was never signed. Refusals:
    /// `ResourceConflict` before the first signature (change nothing;
    /// approve and submit, or cancel); `IssuanceUncertain` while dispatch is
    /// in flight without stored issuance; `Conflict` after a cancel request
    /// or once a candidate is included or the operation is resolved;
    /// `UnsupportedCapability` for chains without same-resource replacement
    /// (Solana, Cosmos, Sui, Aptos, XRPL); `BudgetExceeded` when the bumped
    /// fee would pass the intent's `max_network_fee_base_units`.
    /// Tests: `evm_http_fee_replacement_needs_fresh_approval_and_pays_once`,
    /// `evm_http_stale_replacement_is_rebuilt`,
    /// `evm_http_bounded_replacement_reuses_the_template_grant`.
    pub fn replace(&self, principal: &ApiCredential, id: &IntentId) -> OicResult<IntentRecord> {
        let old = self.get(principal, id, Scope::Propose)?;
        let family = old.built.candidate.operation_family_id.clone();
        if old.built.decoded.is_cancellation() {
            return Err(OicError::new(
                ErrorCode::Conflict,
                "the current candidate is a cancellation; call POST /v1/intents/{id}/cancellation to raise its fee",
            ));
        }
        if old.dispatch == DispatchState::Ready && !old.superseded.is_empty() {
            // A waiting replacement is returned while its evidence can still
            // pass policy; once stale it can never be submitted, so it is
            // rebuilt below from fresh evidence.
            let evidence = &old.built.package.evidence;
            let max_age = old.built.package.policy.max_evidence_age_seconds.min(evidence.max_staleness_seconds);
            if self.clock.now().0.saturating_sub(evidence.observed_at.0) <= max_age {
                // A rebuild that stored this revision may have failed to
                // close the dropped revisions' cases; close them now.
                self.resolve_earlier_gas_cases(&old, "replaced by a rebuilt candidate before it was signed")?;
                return Ok(old);
            }
        }
        // The signed candidate to replace. A stale replacement awaiting
        // approval was never signed, so it is dropped and the new one
        // replaces the last signed candidate instead.
        let (mut superseded, signed) = match (&old.dispatch, &old.issuance) {
            (DispatchState::Signed, Some(issuance)) => (
                old.superseded.clone(),
                ReplacedCandidate { built: old.built.clone(), approvals: old.approvals.clone(), issuance: issuance.clone() },
            ),
            (DispatchState::Ready, None) if !old.superseded.is_empty() => {
                let mut superseded = old.superseded.clone();
                let signed = superseded.pop().ok_or_else(|| OicError::internal("superseded list emptied"))?;
                (superseded, signed)
            }
            (DispatchState::Cancelled, _) if old.issuance.is_some() || !old.superseded.is_empty() => {
                return Err(OicError::new(ErrorCode::Conflict, "cancellation was requested for this operation; no replacement is signed"));
            }
            (DispatchState::Ready | DispatchState::Cancelled, _) => {
                return Err(OicError::resource_conflict(
                    "nothing was signed for this intent; approve and submit the current candidate instead",
                ))
            }
            _ => {
                return Err(OicError::new(
                    ErrorCode::IssuanceUncertain,
                    "dispatch may have reached signers without stored issuance; inspect the operation",
                ))
            }
        };
        self.check_adopted(&family, &signed.built.candidate)?;
        self.check_replaceable(&family, false)?;
        // Above every revision built so far, including a dropped unsigned
        // replacement whose grants the authority may already hold.
        let revision = old
            .built
            .candidate
            .candidate_revision
            .checked_add(1)
            .ok_or_else(|| OicError::invalid_request("candidate revision overflow"))?;
        let (adapter, inputs) = self.build_inputs(
            &old.intent,
            CandidateId::unchecked(format!("api-{family}-r{revision}")),
            revision,
            &signed.built.verified.claims.resources,
            false,
        )?;
        let built = builder::build_replacement(adapter.as_ref(), &inputs, &signed.built.candidate)?;
        superseded.push(signed);
        let mut new = old.clone();
        new.superseded = superseded;
        new.built = built;
        new.approvals = vec![];
        new.issuance = None;
        new.dispatch = DispatchState::Ready;
        new.last_error = None;
        self.store.replace(&old, &new)?;
        // An unsigned replacement rebuilt here is dropped, so its shortage
        // case has nothing left to fund; the new revision is checked anew.
        if old.issuance.is_none() {
            self.resolve_gas_cases(&old, "replaced by a rebuilt candidate before it was signed")?;
        }
        self.publish_operation(&new)?;
        Ok(new)
    }

    /// Build a cancellation of a signed intent's candidate (RFC 0001 §12.2),
    /// requiring propose access.
    ///
    /// How to use: call it when a signed transfer must not land. It first
    /// records a cancel request at the broadcaster (as [`Self::cancel`]
    /// does), so the transfer is never broadcast or replaced again, then
    /// builds revision n+1 with `oic_service_builder::build_cancellation`
    /// from fresh evidence: a transaction on the same chain resource that
    /// moves no asset (EVM: a 0-value self-transfer at the replaced nonce
    /// with both fees raised at least 10%; Bitcoin: a BIP-125 spend of the
    /// same inputs to the wallet's own script at a higher fee and rate).
    /// Approve the returned record's
    /// new candidate (exact grants only; its package shows it as a
    /// cancellation) and `submit` it: the policy is evaluated again, the
    /// family is charged once at its largest claim, and the broadcaster
    /// sends it with `Broadcaster::submit_cancellation`. Once the chain
    /// finalizes it, the replaced candidates are definitively invalidated,
    /// the asset reservation is released, and only the fee is charged; if
    /// the transfer wins the race it settles as usual.
    ///
    /// Repeating the call while the cancellation awaits submit returns the
    /// same record until its evidence is too old for policy, then rebuilds
    /// it at a higher revision (fresh approval needed); calling it after the cancellation was signed builds a
    /// higher-fee cancellation. A fee replacement awaiting approval is
    /// dropped (it was never signed) and the cancellation replaces the last
    /// signed candidate. Refusals: `ResourceConflict` before the first
    /// signature (use [`Self::cancel`], which needs no transaction);
    /// `IssuanceUncertain` while dispatch is in flight without stored
    /// issuance or for a quarantined family; `Conflict` once a candidate is
    /// included or the operation is resolved; `UnsupportedCapability` for
    /// chains without a same-resource cancellation (every adapter but EVM
    /// and Bitcoin, and the EVM Arbitrum fee model); `BudgetExceeded` when the fee would pass
    /// the intent's `max_network_fee_base_units`.
    /// Tests: `evm_http_cancellation_invalidates_the_signed_transfer`;
    /// Bitcoin: `cancellation_*` (adapter-bitcoin) and
    /// `bitcoin_cancellation_invalidates_the_transfer_and_charges_only_its_fee`
    /// (broadcaster).
    pub fn cancellation(&self, principal: &ApiCredential, id: &IntentId) -> OicResult<IntentRecord> {
        let old = self.get(principal, id, Scope::Propose)?;
        let family = old.built.candidate.operation_family_id.clone();
        if old.dispatch == DispatchState::Ready && old.built.decoded.is_cancellation() {
            // A waiting cancellation is returned while its evidence can still
            // pass policy; once stale it can never be submitted, so it is
            // rebuilt below from fresh evidence.
            let evidence = &old.built.package.evidence;
            let max_age = old.built.package.policy.max_evidence_age_seconds.min(evidence.max_staleness_seconds);
            if self.clock.now().0.saturating_sub(evidence.observed_at.0) <= max_age {
                return Ok(old);
            }
        }
        // The signed candidate to cancel. An unsigned replacement or stale
        // cancellation awaiting approval was never signed, so it is dropped
        // and the cancellation replaces the last signed candidate instead.
        // A record cancelled after a signature (`Self::cancel`) still gets
        // its cancellation transaction: that is how the chain invalidates it.
        let (mut superseded, signed) = match (&old.dispatch, &old.issuance) {
            (DispatchState::Signed | DispatchState::Cancelled, Some(issuance)) => (
                old.superseded.clone(),
                ReplacedCandidate { built: old.built.clone(), approvals: old.approvals.clone(), issuance: issuance.clone() },
            ),
            (DispatchState::Ready | DispatchState::Cancelled, None) if !old.superseded.is_empty() => {
                let mut superseded = old.superseded.clone();
                let signed = superseded.pop().ok_or_else(|| OicError::internal("superseded list emptied"))?;
                (superseded, signed)
            }
            (DispatchState::Ready | DispatchState::Cancelled, _) => {
                return Err(OicError::resource_conflict(
                    "nothing was signed for this intent; cancel it with POST /v1/intents/{id}/cancel",
                ))
            }
            _ => {
                return Err(OicError::new(
                    ErrorCode::IssuanceUncertain,
                    "dispatch may have reached signers without stored issuance; inspect the operation",
                ))
            }
        };
        self.check_adopted(&family, &signed.built.candidate)?;
        self.check_replaceable(&family, true)?;
        self.broadcaster.request_cancel(&family)?;
        // Above every revision built so far, including a dropped unsigned
        // replacement whose grants the authority may already hold.
        let revision = old
            .built
            .candidate
            .candidate_revision
            .checked_add(1)
            .ok_or_else(|| OicError::invalid_request("candidate revision overflow"))?;
        let (adapter, inputs) = self.build_inputs(
            &old.intent,
            CandidateId::unchecked(format!("api-{family}-r{revision}")),
            revision,
            &signed.built.verified.claims.resources,
            true,
        )?;
        let built = builder::build_cancellation(adapter.as_ref(), &inputs, &signed.built.candidate)?;
        superseded.push(signed);
        let mut new = old.clone();
        new.superseded = superseded;
        new.built = built;
        new.approvals = vec![];
        new.issuance = None;
        new.dispatch = DispatchState::Ready;
        new.last_error = None;
        self.store.replace(&old, &new)?;
        self.publish_operation(&new)?;
        Ok(new)
    }

    /// Hand `record`'s signed candidate to the broadcaster: a cancellation
    /// through `submit_cancellation`, anything else through `submit`.
    fn broadcast(&self, record: &IntentRecord, signed: &oic_adapter_api::VerifiedSignedTransaction) -> OicResult<()> {
        let family = &record.built.candidate.operation_family_id;
        let profile = &record.intent.chain_profile_id;
        if record.built.decoded.is_cancellation() {
            self.broadcaster.submit_cancellation(family, &record.built.candidate, signed, profile)?;
        } else {
            self.broadcaster.submit(family, &record.built.candidate, signed, profile)?;
        }
        Ok(())
    }

    /// Supersede only a candidate the broadcaster adopted: it is watched and
    /// recovered from there, while a signed one it never received stays
    /// current here so a submit retry hands it over first.
    fn check_adopted(&self, family: &OperationFamilyId, signed: &Candidate) -> OicResult<()> {
        if self.broadcaster.record(family)?.map(|r| r.candidate).as_ref() != Some(signed) {
            return Err(OicError::new(
                ErrorCode::IssuanceUncertain,
                "the signed candidate was not handed to the broadcaster yet; submit again to hand it over, then replace or cancel it",
            ));
        }
        Ok(())
    }

    /// Refuse to sign a replacement the broadcaster would not send: after a
    /// cancel request (unless `cancellation`, which the request permits), or
    /// once a candidate of `family` is included or the family is resolved
    /// or quarantined.
    fn check_replaceable(&self, family: &OperationFamilyId, cancellation: bool) -> OicResult<()> {
        let rec = self
            .broadcaster
            .record(family)?
            .ok_or_else(|| missing("submission record"))?;
        if rec.quarantined {
            return Err(OicError::new(ErrorCode::IssuanceUncertain, "operation family is quarantined by conflicting chain evidence"));
        }
        if rec.cancel_requested_at.is_some() && !cancellation {
            return Err(OicError::new(ErrorCode::Conflict, "cancellation was requested for this operation; no replacement is signed"));
        }
        if rec.lifecycle.terminal_released() || rec.last_inclusion.is_some() {
            return Err(OicError::new(
                ErrorCode::Conflict,
                format!("a candidate of this operation is already included or resolved ({:?}); refresh it instead", rec.lifecycle),
            ));
        }
        Ok(())
    }

    /// Cancel an intent, requiring propose access (RFC 0001 §12.2).
    ///
    /// Before dispatch this is an internal transition: the record becomes
    /// `Cancelled` and is returned; repeating it returns the same record.
    ///
    /// After a signature exists (`Signed`, or a replacement awaiting approval
    /// whose earlier candidates were signed), cancel is only a request. The
    /// record becomes `Cancelled` first, so a concurrent `submit` or
    /// `replace` that read the earlier record fails its compare-and-swap and
    /// signs nothing; then the broadcaster durably records the request
    /// (`Broadcaster::request_cancel`, shown as
    /// `submission.cancel_requested_at` on `GET /v1/operations/{id}`) and
    /// from then on refuses rebroadcasts and replacement candidates. The
    /// signed bytes may still execute and the exposure stays reserved until
    /// chain evidence resolves the operation, so the call returns
    /// `IssuanceUncertain`, never a promise that money cannot move (to
    /// make the chain itself invalidate the signed transaction, build a
    /// cancellation transaction with [`Self::cancellation`]);
    /// repeating it records the request again and answers the same. While
    /// dispatch is in flight without a stored issuance (a first candidate
    /// or a replacement being signed) it returns `IssuanceUncertain` and
    /// records nothing; call it again once `submit` returns. Concurrent
    /// updates and store or access errors propagate. When the current
    /// candidate is a cancellation transaction ([`Self::cancellation`]) the
    /// record is left as is (the request is already recorded) so that
    /// transaction can still be approved and sent; a record cancelled here
    /// can still get one.
    /// Tests: `cancel_during_replacement_submit_signs_nothing`,
    /// `cancel_request_then_cancellation_transaction`.
    pub fn cancel(&self, principal: &ApiCredential, id: &IntentId) -> OicResult<IntentRecord> {
        let old = self.get(principal, id, Scope::Propose)?;
        // A cancellation transaction already recorded the request; its
        // record stays open so it can still be approved, signed and sent.
        if old.built.decoded.is_cancellation() {
            self.broadcaster.request_cancel(&old.built.candidate.operation_family_id)?;
            return Err(OicError::new(
                ErrorCode::IssuanceUncertain,
                "cancellation requested: the cancellation transaction may still be approved and sent; follow the operation for the outcome",
            ));
        }
        // A replacement awaiting approval has no issuance of its own, but the
        // candidates it replaces were signed: cancel is a request here too.
        let signed = old.issuance.is_some() || !old.superseded.is_empty();
        match old.dispatch {
            DispatchState::Dispatching => {
                return Err(OicError::new(
                    ErrorCode::IssuanceUncertain,
                    "cannot cancel while dispatch is in flight; native authority may already exist, cancel again once submit returns",
                ))
            }
            DispatchState::Cancelled => (),
            DispatchState::Ready | DispatchState::Signed => {
                let mut new = old.clone();
                new.dispatch = DispatchState::Cancelled;
                self.store.replace(&old, &new)?;
            }
        }
        // Stop broadcasting first: case bookkeeping never delays it.
        if signed {
            self.broadcaster.request_cancel(&old.built.candidate.operation_family_id)?;
        }
        // The current candidate was never signed, so a shortage case for it
        // has nothing left to fund. Idempotent, so a repeated cancel
        // finishes cleanup an earlier call could not.
        if old.issuance.is_none() {
            self.resolve_gas_cases(&old, "cancelled before this candidate was signed")?;
        }
        if !signed {
            return self.store.get(id);
        }
        Err(OicError::new(
            ErrorCode::IssuanceUncertain,
            "cancellation requested: no further broadcast or replacement, but the signed transaction may still execute; follow the operation for the outcome",
        ))
    }

    /// Refuse before anything is reserved or signed when the wallet's
    /// indexed native holdings, after active reservations, do not cover the
    /// candidate's worst-case native outflow and fees, and open (once) an
    /// `insufficient_gas` case; resolve that case when a later submit finds
    /// enough. Skipped while the reconciler does not index the wallet's
    /// native asset: an unknown balance is left to the chain, as before.
    fn check_native_funds(&self, record: &IntentRecord) -> OicResult<()> {
        let data = self.reconciler.export()?;
        let (wallet, _) = self.wallet(&record.intent.chain_wallet_id)?;
        let Some(native) = data.assets.values().find(|a| a.network_id == wallet.network_id && a.asset == AssetKind::Native) else {
            return Ok(());
        };
        let indexed = data.cursors.contains_key(&wallet.chain_profile_id)
            && data.enrollments.values().any(|e| e.address.chain_wallet_id.as_ref() == Some(&wallet.chain_wallet_id) && e.address.supported_assets.contains(&native.asset_id));
        if !indexed {
            return Ok(());
        }
        let requirement = |claims: &ResourceClaims| {
            claims
                .asset_outflows
                .iter()
                .filter(|o| o.asset_id == native.asset_id)
                .map(|o| o.amount_base_units)
                .chain(claims.native_fees.iter().filter(|f| f.network_id == wallet.network_id).map(|f| f.amount_base_units))
                .try_fold(Amount::ZERO, |a, b| a.checked_add(b))
                .ok_or_else(|| OicError::budget("native requirement overflows"))
        };
        let mut required = requirement(&record.built.verified.claims)?;
        // A replacement and the candidates it replaces can never both
        // execute: the family is charged once, at its largest candidate,
        // instead of the replacement on top of the still-active originals.
        let family = &record.built.candidate.operation_family_id;
        let replacing = (!record.superseded.is_empty()).then_some(family);
        // A cancellation only pays its own fee: raising it to the unwanted
        // transfer's outflow would refuse the cancel for lack of the very
        // funds it exists to stop moving. The family is still left out of
        // the reservations, so its earlier candidates are not counted twice.
        if replacing.is_some() && !record.built.decoded.is_cancellation() {
            let siblings: Vec<ResourceClaims> = self.coordinator.authority().store().read(|s| {
                s.reservations
                    .values()
                    .filter(|r| r.state.is_active() && &r.reservation.operation_family_id == family)
                    .map(|r| r.reservation.claims.clone())
                    .collect()
            })?;
            for claims in &siblings {
                required = required.max(requirement(claims)?);
            }
        }
        let natives = data.assets.values().filter(|a| a.asset == AssetKind::Native).map(|a| (a.network_id.clone(), a.asset_id.clone())).collect();
        let reserved = oic_service_reconciler::wallet_reservations(self.coordinator.authority().store().as_ref(), &self.wallets()?, &wallet, &natives, replacing, |intent| {
            self.store.get(intent).ok().map(|r| r.intent.chain_wallet_id)
        })?
            .get(&native.asset_id)
            .copied()
            .unwrap_or_default();
        let available = self.reconciler.holdings(&wallet.chain_wallet_id, &native.asset_id, reserved)?.available;
        let now = self.clock.now();
        let case_id = gas_case_id(record);
        // Earlier unsigned revisions were dropped; their cases close here
        // too, should the rebuild that dropped them have failed to.
        self.resolve_earlier_gas_cases(record, "superseded by a later candidate")?;
        if available >= required {
            return self.reconciler.resolve_insufficient_gas(&case_id, "native funds covered the transfer when it was sent to signing", now);
        }
        let detail = format!(
            "native available {} ({} after reservations of {}) < required {} for transfer {}; it was not signed",
            available.0, native.asset_id, reserved.0, required.0, record.intent.intent_id
        );
        self.reconciler.open_insufficient_gas(DepositCase {
            case_id: case_id.clone(),
            kind: CaseKind::InsufficientGas,
            severity: CaseSeverity::Warning,
            chain_profile_id: wallet.chain_profile_id.clone(),
            movement_id: None,
            checkpoint_id: None,
            workflow_id: None,
            chain_wallet_id: Some(wallet.chain_wallet_id.clone()),
            asset_id: Some(native.asset_id.clone()),
            amount_base_units: Some(Amount(required.0 - available.0)),
            detail: detail.clone(),
            owner: "treasury-operations".into(),
            state: CaseState::Open,
            opened_at: now,
        })?;
        // A cancellation stores `Cancelled` before it resolves this case, so
        // one that ran since this submit read the record either resolved the
        // case already or is seen here: a cancelled transfer keeps no case.
        if self.store.get(&record.intent.intent_id)?.dispatch == DispatchState::Cancelled {
            self.reconciler.resolve_insufficient_gas(&case_id, "cancelled before this candidate was signed", now)?;
            return Err(OicError::new(ErrorCode::Conflict, format!("transfer {} was cancelled", record.intent.intent_id)));
        }
        Err(OicError::resource_conflict(format!("insufficient native funds for network fees: {detail}; case {case_id}")))
    }
}

impl<S: AuthorityStore> Api<S> {
    /// Resolve the shortage cases of `record`'s current candidate and every
    /// earlier revision; missing or resolved cases are left as they are.
    fn resolve_gas_cases(&self, record: &IntentRecord, resolution: &str) -> OicResult<()> {
        self.resolve_earlier_gas_cases(record, resolution)?;
        self.reconciler.resolve_insufficient_gas(&gas_case_id(record), resolution, self.clock.now())
    }

    /// Resolve the shortage cases of every revision before `record`'s
    /// current candidate: those candidates were dropped unsigned or are
    /// signed and superseded, so none is waiting for funds.
    fn resolve_earlier_gas_cases(&self, record: &IntentRecord, resolution: &str) -> OicResult<()> {
        let now = self.clock.now();
        for revision in 1..record.built.candidate.candidate_revision {
            let id = CaseId::unchecked(format!("insufficient-gas-{}-r{revision}", record.intent.intent_id));
            self.reconciler.resolve_insufficient_gas(&id, resolution, now)?;
        }
        Ok(())
    }
}

/// The insufficient-gas case for the intent's current candidate. A
/// candidate is checked until it is dispatched or cancelled, so repeated
/// checks open one case; a later fee replacement's shortage is a new case
/// instead of the earlier, resolved one.
fn gas_case_id(record: &IntentRecord) -> CaseId {
    CaseId::unchecked(format!("insufficient-gas-{}-r{}", record.intent.intent_id, record.built.candidate.candidate_revision))
}
