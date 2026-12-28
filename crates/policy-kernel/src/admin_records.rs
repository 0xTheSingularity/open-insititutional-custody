//! The administrative records whose hash administrators sign but that only
//! one service acts on. They live here, beside the quorum check, so a signing
//! page can rebuild each hash itself instead of trusting the service's.

use oic_canonical_encoding::domain_hash;
use oic_domain_types::*;
use serde::{Deserialize, Serialize};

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

/// One enrollment or revocation of a governed API credential; what the
/// administrators sign is its hash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiCredentialChange {
    /// Stable id, recorded as proposer or actor. Never reused.
    pub credential_id: CredentialId,
    /// SHA-256 of the bearer token the caller generated.
    pub token_hash: Hash32,
    /// Vaults it covers.
    pub vaults: Vec<VaultId>,
    /// Scopes it holds on them.
    pub scopes: Vec<Scope>,
    /// It stops authenticating at this time.
    pub expires_at: UnixSeconds,
    /// Why, as the proposer gave it.
    pub reason: String,
    /// `true` revokes the enrolled credential with these fields.
    pub revoke: bool,
}

impl ApiCredentialChange {
    /// What the administrators sign.
    pub fn hash(&self) -> OicResult<Hash32> {
        domain_hash(domains::CONFIG_PROPOSAL, &("api-credential", self))
    }
}

/// One wallet's holdings of one asset when a re-anchor was proposed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReanchorBalance {
    /// Custody wallet.
    pub chain_wallet_id: ChainWalletId,
    /// Its address.
    pub address: Bytes,
    /// Watched asset.
    pub asset_id: AssetId,
    /// Balance on chain at the new anchor.
    pub chain_balance: Amount,
    /// Balance the journal holds; all that stays spendable.
    pub journal_balance: Amount,
}

/// Exactly what administrators sign to move a scan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanReanchor {
    /// Institution of this install.
    pub institution_id: InstitutionId,
    /// Environment of this install.
    pub environment_id: EnvironmentId,
    /// Profile whose scan moves.
    pub chain_profile_id: ChainProfileId,
    /// Genesis hash the endpoint reported.
    pub genesis_hash: Bytes,
    /// Scan anchor being replaced, when the profile had one.
    pub old_anchor: Option<(u64, Bytes)>,
    /// Last block scanned; nothing after it up to the new anchor will be.
    pub last_scanned: (u64, Bytes),
    /// Block the scan restarts after.
    pub new_anchor: (u64, Bytes),
    /// Every watched wallet and asset.
    pub balances: Vec<ReanchorBalance>,
    /// Why, as the proposer stated it.
    pub reason: String,
}

impl ScanReanchor {
    /// The hash administrators sign.
    pub fn hash(&self) -> OicResult<Hash32> {
        domain_hash(domains::CONFIG_PROPOSAL, &("scan-reanchor", self))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalCorrection {
    /// Must be the reconciler's institution.
    pub institution_id: InstitutionId,
    /// Must be the reconciler's environment.
    pub environment_id: EnvironmentId,
    /// The open difference case it resolves.
    pub case_id: CaseId,
    /// The checkpoint whose difference it posts.
    pub checkpoint_id: CheckpointId,
    /// The wallet whose holdings it adjusts.
    pub chain_wallet_id: ChainWalletId,
    /// The asset it adjusts.
    pub asset_id: AssetId,
    /// Credit or debit.
    pub side: EntrySide,
    /// Exactly the checkpoint difference, in base units.
    pub amount: Amount,
    /// Why, recorded with the entry.
    pub reason: String,
}

impl JournalCorrection {
    /// Return the domain-separated hash administrators sign to authorize this
    /// exact correction. Canonical encoding errors propagate.
    pub fn hash(&self) -> OicResult<Hash32> {
        domain_hash(domains::CONFIG_PROPOSAL, &("journal-correction", self))
    }
}
