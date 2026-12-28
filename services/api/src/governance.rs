//! Privileged configuration over the API (RFC 0001 §4.2, §13.1): vaults,
//! wallet enrollment, destination and policy proposals, recovery-ceremony
//! proposals, signer trust and governance proposals (`signer_trust.rs`),
//! vault freeze, and reconciliation corrections.
//!
//! How to use: an `administer` credential proposes a change
//! ([`Api::propose_destination`], [`Api::propose_policy`],
//! [`Api::enroll_wallet`]; a `recover` credential uses
//! [`Api::propose_recovery_ceremony`]). The proposal records a before/after
//! [`ConfigDiff`] and the hash administrators sign. Each administrator posts a
//! [`CredentialSignature`] over that hash to [`Api::approve_configuration`].
//! When the authority's administrative quorum is met the change narrows and
//! activates at once, or widens and is scheduled for the active policy's
//! `privilege_expansion_delay_seconds`; [`Api::activate_configuration`] then
//! applies it when due. Proposal ids are derived from the signed hash, so
//! repeating a proposal returns the same record.
//!
//! The API bearer credential only gates the route. The administrative
//! signatures are the authorization: they are verified against the
//! authority's configured admin keys, and policies are re-verified by the
//! authority itself. See `services/api/tests/governance.rs`.

use crate::*;
use oic_authorization_state::{
    CredentialChange, destination_diff, policy_diff, ChangeDirection, ConfigDiff, DiffEntry, FreezeProposal, FreezeScope, PolicyChangeOutcome, UnfreezeProposal,
};
use oic_canonical_encoding::domain_hash;
use oic_policy_kernel::{count_quorum_signatures, destination_hash, policy_hash, ApproverKey};
use oic_peer_wire::{CeremonyOpen, CeremonyProcedure};
use oic_service_reconciler::JournalCorrection;

/// The kind of key ceremony a recovery proposal authorizes (RFC 0001 §7.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryCeremonyKind {
    /// Restore signing capability from the recovery profile.
    Recovery,
    /// Replace one or more share holders while keeping the public key.
    ShareReplacement,
    /// Generate a new key epoch.
    Rotation,
}

/// A request to run a key ceremony that changes who controls a key.
///
/// How to use: post it to `POST /v1/recovery-ceremonies/proposals` with the
/// key's new participant set and threshold. It becomes an approved
/// configuration proposal after the administrative quorum signs and the
/// expansion delay passes. With a [`CeremonyRunner`] configured
/// (`Api::ceremonies`), activation opens the signer-core ceremony
/// `recovery-<proposal_id>` at the key's next epoch: `rotation` and
/// `recovery` run a share refresh among `new_participants` (members may be
/// dropped, none added), `share_replacement` repairs the lost share of
/// `replaced` with every other participant helping. Without a runner the
/// ceremony runs in separately provisioned key-ceremony tooling, which must
/// check the proposal is `active` before it starts. Not audited; never use
/// with real funds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryCeremony {
    /// The key the ceremony changes.
    pub key_id: KeyId,
    /// Recovery, share replacement or rotation.
    pub kind: RecoveryCeremonyKind,
    /// Participant set after the ceremony.
    pub new_participants: Vec<ParticipantId>,
    /// Threshold after the ceremony.
    pub new_threshold: u16,
    /// Name of the recovery profile the ceremony follows.
    pub recovery_profile: String,
    /// Why, recorded in the proposal.
    pub reason: String,
    /// `share_replacement` only: the participant whose lost share the
    /// ceremony repairs; it must be one of `new_participants`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced: Option<ParticipantId>,
    /// The key epoch the change is computed from. Optional in a request;
    /// the API sets it to the enrolled epoch (and refuses another), so
    /// administrators sign it. Activation is rejected once the key has
    /// moved to another epoch, and for a stored proposal without it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_epoch: Option<Epoch>,
    /// The vaults with a wallet on the key when the change was proposed,
    /// sorted. Optional in a request; the API sets it (and refuses another
    /// set), so administrators sign it, and activation is rejected once a
    /// wallet in another vault joined or left the key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vaults: Option<Vec<VaultId>>,
}

/// Opens the signer-core key ceremony an active recovery-ceremony proposal
/// authorizes (RFC 0001 §6.1, §7.4). [`oic_service_signer_core::ipc::Client`]
/// implements it over a signer core's local socket; any one core of the
/// key's committee relays the open to the others.
pub trait CeremonyRunner: Send + Sync {
    /// Open `open`. Opening a ceremony this runner already opened with the
    /// same id succeeds, so a retried activation does not fail. Errors:
    /// the core's refusal (`Conflict` for a key already being refreshed or
    /// repaired, `InvalidRequest` for a committee the roster does not list).
    fn open(&self, open: CeremonyOpen) -> OicResult<()>;
    /// The descriptor ceremony `id` produced on this runner's core, or
    /// `None` while it runs. The core answers from its durable record of
    /// the ceremony after the status is swept (deadline or restart), while
    /// it still holds the share set that ceremony derived. Errors:
    /// `NotFound` for a ceremony the core does not know or no longer holds
    /// the output of, `SessionRejected` for one it aborted.
    fn completed(&self, id: &SigningSessionId) -> OicResult<Option<KeyDescriptor>>;
}

impl CeremonyRunner for oic_service_signer_core::ipc::Client {
    fn open(&self, open: CeremonyOpen) -> OicResult<()> {
        // `Ok(true)`: the core knows the ceremony; `Ok(false)`: it does not;
        // an error: it could not tell, which the caller retries rather than
        // taking as a refusal.
        let known = |id: &SigningSessionId| match self.ceremony_status(id) {
            Ok(_) => Ok(true),
            Err(e) if e.code == ErrorCode::NotFound => Ok(false),
            Err(e) => Err(e),
        };
        if known(&open.ceremony_id)? {
            return Ok(());
        }
        // A concurrent activation of the same proposal, or a retry whose
        // acknowledgement was lost, may have opened it between the probe and
        // this call; the core then refuses the repeated id.
        let id = open.ceremony_id.clone();
        match self.open_ceremony(open) {
            Ok(()) => Ok(()),
            Err(e) => match known(&id)? {
                true => Ok(()),
                false => Err(e),
            },
        }
    }

    fn completed(&self, id: &SigningSessionId) -> OicResult<Option<KeyDescriptor>> {
        match self.ceremony_status(id)? {
            oic_service_signer_core::CeremonyStatus::Complete(descriptor) => Ok(Some(*descriptor)),
            oic_service_signer_core::CeremonyStatus::Running => Ok(None),
            oic_service_signer_core::CeremonyStatus::Aborted => Err(OicError::new(ErrorCode::SessionRejected, "the signer cores aborted this ceremony")),
        }
    }
}

/// Refuse (`InvalidRequest`) a recovery proposal not made for `key`'s
/// enrolled epoch, including one stored before proposals recorded their
/// epoch: administrators approved it against a key they may never have seen.
fn check_bound_epoch(key: &KeyDescriptor, ceremony: &RecoveryCeremony) -> OicResult<()> {
    match ceremony.key_epoch {
        Some(epoch) if epoch == key.key_epoch => Ok(()),
        Some(epoch) => Err(OicError::invalid_request(format!("the proposal was made for key epoch {}, but epoch {} is enrolled now; propose again", epoch.0, key.key_epoch.0))),
        None => Err(OicError::invalid_request("the proposal records no key epoch (it predates epoch binding); propose again")),
    }
}

/// The ceremony an active `ceremony` proposal for `key` runs: a refresh for
/// rotation and recovery, at the key's next epoch, or a repair of `replaced`
/// for share replacement, at the key's current epoch for FROST (which
/// rebuilds the lost share in place) and at the next one for cggmp24 (whose
/// repair is a refresh the target joins). `InvalidRequest` when the proposal
/// names no ceremony the signer cores run.
pub fn recovery_ceremony_open(proposal_id: &str, key: &KeyDescriptor, ceremony: &RecoveryCeremony, now: UnixSeconds) -> OicResult<CeremonyOpen> {
    check_bound_epoch(key, ceremony)?;
    let procedure = match (ceremony.kind, &ceremony.replaced) {
        (RecoveryCeremonyKind::Rotation | RecoveryCeremonyKind::Recovery, None) if ceremony.new_participants.iter().all(|p| key.participants.contains(p)) => {
            CeremonyProcedure::Refresh
        }
        (RecoveryCeremonyKind::ShareReplacement, Some(target)) if ceremony.new_participants == key.participants && key.participants.contains(target) => {
            CeremonyProcedure::Repair { helpers: key.participants.iter().filter(|p| *p != target).cloned().collect(), target: target.clone() }
        }
        _ => {
            return Err(OicError::invalid_request(
                "signer cores refresh among existing participants or repair one named participant's share of the same set; other changes need a new key",
            ))
        }
    };
    let key_epoch = if matches!(procedure, CeremonyProcedure::Repair { .. }) && key.backend_id == oic_crypto_provider_frost_ed25519::BACKEND_ID {
        key.key_epoch
    } else {
        Epoch(key.key_epoch.0.checked_add(1).ok_or_else(|| OicError::invalid_request("key epoch exhausted"))?)
    };
    Ok(CeremonyOpen {
        ceremony_id: SigningSessionId::unchecked(format!("recovery-{proposal_id}")),
        ceremony: oic_crypto_provider::KeygenCeremony {
            key_id: key.key_id.clone(),
            key_epoch,
            institution_id: key.institution_id.clone(),
            environment_id: key.environment_id.clone(),
            participants: ceremony.new_participants.clone(),
            threshold: ceremony.new_threshold,
            networks: key.networks.clone(),
            recovery_profile: ceremony.recovery_profile.clone(),
        },
        procedure,
        deadline: UnixSeconds(now.0.saturating_add(oic_service_signer_core::MAX_CEREMONY_SECONDS)),
    })
}

/// A request to retire every active custody approval credential of one
/// person, for example when they are offboarded.
///
/// How to use: post `{ "person_id": "...", "reason": "..." }` to
/// `POST /v1/approval-credentials/retirements`. Each credential becomes one
/// narrowing configuration proposal whose `signed_hash` is the
/// `CredentialChange` hash; when the administrative quorum signs it, the
/// authority retires the credential and refuses its later grants.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproverRetirement {
    /// The person whose approval credentials to retire (`person_id` of the
    /// enrolled `ApproverCredential`, the console member's user id).
    pub person_id: CredentialId,
    /// Why, recorded in each proposal's diff.
    pub reason: String,
}

/// A request to let one more passkey approve transfers.
///
/// How to use: the approver's browser creates an approval-only passkey, a
/// caller that knows who is signed in checks the registration, and posts this
/// to `POST /v1/approval-credentials/enrollments`. The reply lists the
/// configuration proposals still to be signed, in order: the signers' trust
/// configuration that lists the key, then the authority's enrollment of it.
/// Posting again returns what is left, so a proposal another change displaced
/// is made again. Keys are never edited: retire one and enroll another.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproverEnrollment {
    /// The credential to enroll; its key must be `web_authn`.
    pub credential: ApproverCredential,
    /// The passkey's raw credential id, which a browser needs to ask for it.
    pub raw_credential_id: Bytes,
    /// What its owner calls it, such as `Ledger`.
    pub label: String,
}

/// One passkey enrolled for approvals, as `GET /v1/approval-credentials`
/// lists it for the approver page.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApproverPasskey {
    /// The credential grants name.
    pub credential_id: CredentialId,
    /// The person it belongs to.
    pub person_id: CredentialId,
    /// What its owner calls it.
    pub label: String,
    /// The raw credential id for `allowCredentials`.
    pub raw_credential_id: Bytes,
    /// The site the passkey works on.
    pub rp_id: String,
    /// The approval role its grants must claim.
    pub role: ApprovalRole,
}

const APPROVER_PASSKEY: &str = "approver-passkey";
/// Longest raw credential id WebAuthn allows.
const MAX_RAW_CREDENTIAL_ID: usize = 1023;
const MAX_KEY_LABEL: usize = 64;

/// Body of `POST /v1/destinations/resign`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DestinationResign {
    /// The destination signed again.
    pub destination_id: DestinationId,
    /// The enrolled version signed again; the newest enrolled one when
    /// absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u32>,
    /// Administrator signatures the re-signed version must carry.
    pub min_signatures: u8,
}

/// One privileged configuration change awaiting or past its quorum.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigurationChange {
    /// A new destination version; `administrative_signatures` are filled from approvals.
    /// `min_signatures` is set by a re-signing (`POST /v1/destinations/resign`)
    /// of an enrolled version: the proposal waits for that many administrator
    /// signatures and then replaces the stored copy's signatures.
    Destination {
        destination: CounterpartyDestination,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_signatures: Option<u8>,
    },
    /// A policy bundle; `administrative_signatures` are filled from approvals.
    /// `min_signatures` is set by a re-signing (`POST /v1/policies/resign`):
    /// the proposal waits for that many administrator signatures.
    Policy {
        bundle: PolicyBundle,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_signatures: Option<u8>,
    },
    /// A chain wallet and the key descriptor its ceremony produced.
    Wallet { wallet: ChainWallet, key: Box<KeyDescriptor> },
    /// Authorization to run a key ceremony.
    RecoveryCeremony { ceremony: RecoveryCeremony },
    /// Enrollment or retirement of one custody approval credential; the
    /// authority applies it with the collected admin signatures.
    ApprovalCredential { change: CredentialChange },
    /// A token to enroll and the next material enrollment that lists it;
    /// administrators sign the enrollment's hash (see `assets.rs`).
    Asset { asset: Asset, enrollment: MaterialEnrollment },
    /// The key descriptor a completed recovery ceremony produced (a new
    /// epoch of an enrolled key) and the next material enrollment that
    /// lists it; administrators sign the enrollment's hash. `ceremony_id`
    /// is the signer-core ceremony that produced `key`: activation asks the
    /// cores for it again and enrolls only while they still hold that share
    /// set.
    KeyEnrollment { key: Box<KeyDescriptor>, enrollment: MaterialEnrollment, ceremony_id: SigningSessionId },
    /// The material enrollment in force, one epoch up and otherwise
    /// unchanged, to collect at least `min_signatures` administrator
    /// signatures (see `assets.rs`): how administrators prepare an
    /// enrollment for a higher quorum before raising it.
    Enrollment { enrollment: MaterialEnrollment, min_signatures: u8 },
    /// The next signer trust configuration, signer governance included;
    /// administrators sign `signer_trust_hash` (see `signer_trust.rs`).
    /// `min_signatures` is set by a re-signing (`POST /v1/signer-trust/resign`):
    /// the proposal waits for that many administrator signatures.
    SignerTrust {
        config: Box<oic_signer::SignerTrustConfig>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_signatures: Option<u8>,
    },
    /// Enrollment or revocation of a governed API credential (see
    /// `credentials.rs`); administrators sign the change's hash.
    ApiCredential { change: ApiCredentialChange },
    /// The next administrative roster, shared by the authority and the
    /// signers; administrators sign `admin_roster_hash` (see
    /// `admin_roster.rs`).
    AdminRoster { roster: Box<oic_signer::AdminRoster> },
    /// Restart a chain scan at a recent finalized block, skipping history the
    /// endpoint no longer serves (see `reanchor.rs`); administrators sign
    /// [`crate::ScanReanchor::hash`].
    Reanchor { reanchor: Box<crate::ScanReanchor> },
}

/// Where a configuration proposal is in its lifecycle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalState {
    /// Fewer valid administrative signatures than the quorum.
    PendingApprovals,
    /// Quorum met; a widening change waits until `activates_at`.
    Scheduled { activates_at: UnixSeconds },
    /// In force since `at`; `commit_sequence` is the authority's audit
    /// receipt for policy changes.
    Active { at: UnixSeconds, commit_sequence: Option<u64> },
    /// The change can no longer apply (for example a newer policy epoch
    /// activated first); `reason` says why.
    Rejected { reason: String },
}

/// A stored configuration proposal: the change, what administrators sign,
/// the before/after diff, collected signatures, and state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigurationProposal {
    /// `cfg-<hex>`, derived from `signed_hash`.
    pub proposal_id: String,
    /// The proposed change.
    pub change: ConfigurationChange,
    /// Administrators sign these 32 bytes with Ed25519.
    pub signed_hash: Hash32,
    /// Before/after diff and whether the change widens or narrows.
    pub diff: ConfigDiff,
    /// The API credential that proposed it.
    pub proposed_by: CredentialId,
    /// When it was proposed.
    pub proposed_at: UnixSeconds,
    /// Valid administrative signatures collected so far.
    pub signatures: Vec<CredentialSignature>,
    /// Lifecycle state.
    pub state: ProposalState,
}

/// A wallet enrolled through the API, with its key, waiting for or past activation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrolledWallet {
    /// The wallet; inactive until its proposal activates.
    pub wallet: ChainWallet,
    /// Its key descriptor.
    pub key: KeyDescriptor,
    /// The configuration proposal that activates it.
    pub proposal_id: String,
}

/// The newest epoch of a key, enrolled by an activated key-enrollment
/// proposal after a refresh or repair. Stored under kind `key`, id
/// `<key_id>@<key_epoch>`; the newest supersedes the catalog's or the
/// enrolled wallet's descriptor, for the key and for each of `users`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct EnrolledKey {
    pub key: KeyDescriptor,
    /// The super wallet user keys on this network key, moved to its new
    /// epoch with it (`oic_crypto_provider::user_key_descriptor`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<KeyDescriptor>,
    pub proposal_id: String,
}

/// Body of `POST /v1/vaults/{vault_id}/freeze`: a designated responder's
/// signature over `FreezeProposal::new(institution, environment,
/// FreezeScope::Vault { vault_id }, by, reason).hash()`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FreezeRequest {
    /// The freeze responder's credential id.
    pub by: CredentialId,
    /// Why, bound into the signed proposal.
    pub reason: String,
    /// The responder's Ed25519 signature over the proposal hash.
    pub signature: SignatureBytes,
}

/// What a committed freeze or halt returns: its scope, the authority commit
/// sequence that orders it, and `unfreeze_hash`, the 32 bytes the
/// administrative quorum signs (Ed25519) to lift exactly this freeze.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreezeReceipt {
    /// What is frozen (a vault, or everything for a halt).
    pub scope: FreezeScope,
    /// The authority commit sequence of the freeze.
    pub commit_sequence: u64,
    /// The hash administrators sign to lift it.
    pub unfreeze_hash: Hash32,
}

/// One freeze in force, as `GET /v1/freezes` lists it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreezeView {
    /// What is frozen (a vault, or everything for a halt).
    pub scope: FreezeScope,
    /// The ordered commit point: releases committed before it stand.
    pub at_commit_sequence: u64,
    /// The designated responder who froze it.
    pub by: CredentialId,
    /// The responder's reason, as signed.
    pub reason: String,
    /// The hash the administrative quorum signs to lift exactly this freeze.
    pub unfreeze_hash: Hash32,
}

/// Body of `POST /v1/vaults/{id}/unfreeze` and `POST /v1/halt/lift`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnfreezeRequest {
    /// Administrative quorum signatures over the receipt's `unfreeze_hash`.
    pub signatures: Vec<CredentialSignature>,
}

/// Body of `POST /v1/vaults/{vault_id}/wallets`: the wallet to enroll and
/// the key descriptor its completed ceremony produced.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WalletEnrollmentRequest {
    /// The wallet to enroll.
    pub wallet: ChainWallet,
    /// Its key descriptor from the completed ceremony.
    pub key: KeyDescriptor,
}

/// Body of `POST /v1/reconciliation/corrections`: an exact journal
/// correction and the administrative signatures over `correction.hash()`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorrectionRequest {
    /// The exact correction to apply.
    pub correction: JournalCorrection,
    /// Administrative signatures over `correction.hash()`.
    pub signatures: Vec<CredentialSignature>,
}

fn destination_record_id(id: &DestinationId, version: u32) -> String {
    format!("{id}#{version:010}")
}

pub(crate) fn proposal_id_for(hash: &Hash32) -> String {
    format!("cfg-{}", &hash.to_hex()[..32])
}

/// Serializes, within this process, every configuration proposal step,
/// every signature appended to a proposal and the signer trust installed at
/// start: a check against the signer governance in force and the write that
/// relies on it run with no signer trust change between them, and a step
/// that puts a change in force persists it before another signature lands.
pub(crate) static GOVERNANCE_WRITES: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

impl<S: AuthorityStore> Api<S> {
    /// Every vault this deployment knows: the trusted catalog plus vaults
    /// created through `POST /v1/vaults`.
    pub fn vaults(&self) -> OicResult<BTreeMap<VaultId, Vault>> {
        let mut out = self.catalog.vaults.clone();
        for v in self.store.records::<Vault>("vault")? {
            out.entry(v.vault_id.clone()).or_insert(v);
        }
        Ok(out)
    }

    /// A vault from the catalog or the store; `NotFound` when absent.
    pub fn vault(&self, id: &VaultId) -> OicResult<Vault> {
        if let Some(v) = self.catalog.vaults.get(id) {
            return Ok(v.clone());
        }
        self.store.record("vault", id.as_str())?.ok_or_else(|| missing("vault"))
    }

    /// A wallet and its key from the catalog, or from API enrollment
    /// (including a not yet active enrollment, whose `wallet.active` is false).
    pub fn wallet(&self, id: &ChainWalletId) -> OicResult<(ChainWallet, KeyDescriptor)> {
        if let Some(w) = self.catalog.wallets.get(id) {
            let key = self.catalog.keys.get(&w.key_id).ok_or_else(|| missing("key descriptor"))?;
            return Ok(at_key_epoch(w.clone(), self.newest_epoch(key.clone())?));
        }
        let e: EnrolledWallet = self.store.record("wallet", id.as_str())?.ok_or_else(|| missing("wallet"))?;
        Ok(at_key_epoch(e.wallet, self.newest_epoch(e.key)?))
    }

    /// `key`, or the newer epoch of it a key-enrollment proposal enrolled:
    /// the same key ID and group public key, since a refresh keeps both.
    pub(crate) fn newest_epoch(&self, key: KeyDescriptor) -> OicResult<KeyDescriptor> {
        let newest = self
            .store
            .records::<EnrolledKey>("key")?
            .into_iter()
            .flat_map(|e| std::iter::once(e.key).chain(e.users))
            .filter(|k| k.key_id == key.key_id && k.public_key == key.public_key)
            .max_by_key(|k| k.key_epoch);
        Ok(newest.filter(|k| k.key_epoch > key.key_epoch).unwrap_or(key))
    }

    /// Every wallet this deployment knows: the catalog plus API-enrolled
    /// wallets (active or not). Use it wherever a per-wallet view, such as
    /// `GET /v1/wallets/{id}/balances`, must also cover enrolled wallets.
    pub fn wallets(&self) -> OicResult<Vec<ChainWallet>> {
        let mut out: BTreeMap<ChainWalletId, ChainWallet> = self.catalog.wallets.clone().into_iter().collect();
        for e in self.store.records::<EnrolledWallet>("wallet")? {
            out.entry(e.wallet.chain_wallet_id.clone()).or_insert(e.wallet);
        }
        Ok(out.into_values().collect())
    }

    /// Every enrolled version of `id`, oldest first, from the catalog and
    /// from activated destination proposals.
    pub fn destination_versions(&self, id: &DestinationId) -> OicResult<Vec<CounterpartyDestination>> {
        let mut out: BTreeMap<u32, CounterpartyDestination> =
            self.catalog.destinations.range((id.clone(), 0)..=(id.clone(), u32::MAX)).map(|((_, v), d)| (*v, d.clone())).collect();
        for d in self.store.records::<CounterpartyDestination>("destination")? {
            if &d.destination_id == id {
                match out.get(&d.version) {
                    // A re-signed copy of the same version (same hash, more
                    // signatures) replaces the provisioned one.
                    Some(c) if destination_hash(c)? == destination_hash(&d)? => {
                        out.insert(d.version, d);
                    }
                    Some(_) => {}
                    None => {
                        out.insert(d.version, d);
                    }
                }
            }
        }
        Ok(out.into_values().collect())
    }

    /// The newest version of every destination, provisioned or activated by
    /// proposal: the ones a new transfer can name.
    pub fn destinations(&self) -> OicResult<Vec<CounterpartyDestination>> {
        let mut ids: std::collections::BTreeSet<DestinationId> = self.catalog.destinations.keys().map(|(id, _)| id.clone()).collect();
        ids.extend(self.store.records::<CounterpartyDestination>("destination")?.into_iter().map(|d| d.destination_id));
        let mut out = Vec::new();
        for id in ids {
            out.extend(self.destination_versions(&id)?.pop());
        }
        Ok(out)
    }

    /// The signing participants for a key: the catalog's enrolled set (while
    /// the key's current epoch still lists every member and its threshold
    /// fits), else the first `threshold` participants of the key. For a
    /// super wallet user key (`POST /v1/users`) the user party
    /// `sw-user:<root>` follows the validators, so a newly enrolled user
    /// signs without a catalog entry. A participant its domain halted
    /// ([`SignerDomains`]) is replaced by the next running one in key order,
    /// so losing a permitted participant only reduces availability; fewer
    /// running than the threshold is `NodeHalted`, before anything is
    /// reserved.
    /// Verify: cargo test -p oic-service-api --test http_flow user_key
    pub fn participants(&self, key: &KeyDescriptor) -> OicResult<Vec<ParticipantId>> {
        let halted = self.halted_participants()?;
        // The catalog's choice, unless one of its members is halted, or a
        // refresh enrolled since dropped one of them or raised the
        // threshold above it.
        if let Some(p) = self.catalog.participants.get(&key.key_id) {
            if !p.iter().any(|p| halted.contains(p)) && p.len() >= usize::from(key.threshold) && p.iter().all(|m| key.participants.contains(m)) {
                return Ok(p.clone());
            }
        }
        let running: Vec<ParticipantId> = key.participants.iter().filter(|p| !halted.contains(*p)).cloned().collect();
        if running.len() < usize::from(key.threshold) {
            let stopped: Vec<String> = key.participants.iter().filter(|p| halted.contains(*p)).map(|p| p.to_string()).collect();
            return Err(OicError::new(
                ErrorCode::NodeHalted,
                format!("key {} needs {} signers but its domains halted {}", key.key_id, key.threshold, stopped.join(", ")),
            ));
        }
        let mut participants: Vec<ParticipantId> = running.into_iter().take(usize::from(key.threshold)).collect();
        if oic_crypto_provider::user_key_network(key).is_some() {
            participants.push(oic_crypto_provider::user_participant_id(&oic_crypto_provider::UserKeyId::parse(&key.key_id)?.root_id));
        }
        Ok(participants)
    }

    /// Require `scope` on every vault this deployment knows, for
    /// institution-wide configuration such as destinations and policies.
    /// Fails with `ScopeMismatch` when any vault is missing from the credential.
    pub fn authorize_institution(&self, principal: &ApiCredential, scope: Scope) -> OicResult<()> {
        let vaults = self.vaults()?;
        if vaults.is_empty() {
            return Err(OicError::scope("institution has no vaults"));
        }
        for vault in vaults.keys() {
            self.authorize(principal, vault, scope)?;
        }
        Ok(())
    }

    /// Create a vault (`POST /v1/vaults`), requiring `administer` on every
    /// existing vault and on the new vault id itself.
    ///
    /// How to use: provision the administrator's credential for the new
    /// vault id first (credential provisioning is domain-local), then post
    /// the vault. Institution-wide routes require their scope on every vault,
    /// so a vault no credential covers would lock every administrator out of
    /// them; the new-id check refuses that with `ScopeMismatch` before
    /// anything is stored. The vault must name this institution and
    /// environment. Repeating the same body returns it; a different body
    /// under an existing id is `Conflict`. A new vault grants nothing by
    /// itself: it needs an enrolled wallet and a policy rule.
    pub fn create_vault(&self, principal: &ApiCredential, vault: Vault) -> OicResult<Vault> {
        self.authorize_institution(principal, Scope::Administer)?;
        self.authorize(principal, &vault.vault_id, Scope::Administer)?;
        let config = self.coordinator.authority().config();
        if vault.institution_id != config.institution_id
            || vault.environment_id != config.environment_id
            || VaultId::new(vault.vault_id.to_string()).is_none()
            || vault.display_name.trim().is_empty()
        {
            return Err(OicError::invalid_request("vault institution, environment, id, or display name"));
        }
        if let Some(existing) = self.catalog.vaults.get(&vault.vault_id) {
            return if existing == &vault { Ok(vault) } else { Err(OicError::new(ErrorCode::Conflict, "vault id already exists")) };
        }
        let stored = self.store.insert_record("vault", vault.vault_id.as_str(), &vault)?;
        if stored != vault {
            return Err(OicError::new(ErrorCode::Conflict, "vault id already exists"));
        }
        Ok(stored)
    }

    /// Propose enrolling a wallet whose key ceremony has completed
    /// (`POST /v1/vaults/{vault_id}/wallets`), requiring `administer` on the vault.
    ///
    /// Checks the wallet names the vault, a catalog chain profile and its
    /// network, and `key`; that the key belongs to this institution, covers
    /// the network, has a threshold within its participants, and records a
    /// recovery profile; and that the profile's adapter derives exactly
    /// `wallet.address` from the key. The wallet is stored with
    /// `active: false` and is refused for intents until the proposal
    /// activates (§13.1: no deposit address before the ceremony and recovery
    /// metadata are committed). Adding signing capability always widens.
    pub fn enroll_wallet(&self, principal: &ApiCredential, vault_id: &VaultId, mut wallet: ChainWallet, key: KeyDescriptor) -> OicResult<ConfigurationProposal> {
        self.authorize(principal, vault_id, Scope::Administer)?;
        self.vault(vault_id)?;
        let config = self.coordinator.authority().config();
        let profile = self.catalog.profiles.get(&wallet.chain_profile_id).ok_or_else(|| missing("chain profile"))?;
        if wallet.vault_id != *vault_id
            || wallet.network_id != profile.network_id
            || wallet.key_id != key.key_id
            || wallet.key_epoch != key.key_epoch
            || key.institution_id != config.institution_id
            || key.environment_id != config.environment_id
            || !key.networks.contains(&wallet.network_id)
            || key.threshold == 0
            || usize::from(key.threshold) > key.participants.len()
            || key.recovery_profile.trim().is_empty()
            || ChainWalletId::new(wallet.chain_wallet_id.to_string()).is_none()
        {
            return Err(OicError::invalid_request("wallet must name this vault, its profile network, and a complete key descriptor with recovery metadata"));
        }
        // Serialized with proposal activation: a recovery ceremony checks
        // the vaults on its key and opens under this lock, so a wallet that
        // adds a vault lands before (and rejects it) or after the open.
        let _serial = GOVERNANCE_WRITES.lock();
        // A key ID names one group key: a refresh moves every wallet on it,
        // so a wallet must not bind the ID to another public key.
        let known = self
            .catalog
            .keys
            .get(&key.key_id)
            .cloned()
            .into_iter()
            .chain(self.store.records::<EnrolledKey>("key")?.into_iter().flat_map(|e| std::iter::once(e.key).chain(e.users)))
            .chain(self.store.records::<EnrolledWallet>("wallet")?.into_iter().map(|e| e.key));
        for other in known {
            if other.key_id == key.key_id && other.public_key != key.public_key {
                return Err(OicError::new(ErrorCode::Conflict, format!("key ID {} already names another public key", key.key_id)));
            }
        }
        let adapter = self.catalog.adapters.get(&profile.adapter_id).ok_or_else(|| missing("adapter"))?;
        let (address, display) = adapter.derive_address(&key.public_key)?;
        if address != wallet.address || display != wallet.address_display {
            return Err(OicError::invalid_request("wallet address is not the adapter's address for this key"));
        }
        if self.catalog.wallets.contains_key(&wallet.chain_wallet_id) {
            return Err(OicError::new(ErrorCode::Conflict, "wallet id already enrolled"));
        }
        wallet.active = false;
        let hash = domain_hash(domains::CONFIG_PROPOSAL, &("wallet-enrollment", &wallet, &key))?;
        let diff = ConfigDiff {
            entries: vec![DiffEntry {
                path: format!("vaults[{vault_id}].wallets[{}]", wallet.chain_wallet_id),
                before: None,
                after: Some(format!("{} on {} (key {} epoch {}, {}-of-{})", wallet.address_display, wallet.network_id, key.key_id, key.key_epoch, key.threshold, key.participants.len())),
                widens: true,
            }],
            direction: ChangeDirection::Widening,
        };
        let proposal = self.new_proposal(principal, ConfigurationChange::Wallet { wallet: wallet.clone(), key: Box::new(key.clone()) }, hash, diff)?;
        let enrolled = EnrolledWallet { wallet, key, proposal_id: proposal.proposal_id.clone() };
        if self.store.insert_record("wallet", enrolled.wallet.chain_wallet_id.as_str(), &enrolled)?.proposal_id != proposal.proposal_id {
            return Err(OicError::new(ErrorCode::Conflict, "wallet id already enrolled by another proposal"));
        }
        Ok(proposal)
    }

    /// Propose a new destination version (`POST /v1/destinations/proposals`),
    /// requiring `administer` on every vault.
    ///
    /// The version must be newer than every enrolled version of its id, its
    /// network must be a catalog profile's network, its allowed assets must be
    /// enrolled on that network, and it must carry no signatures (they are
    /// collected by approval). Administrators sign `destination_hash`, the
    /// same hash signers and the approval client verify. A new beneficiary,
    /// address, or broader asset list widens; anything else narrows.
    pub fn propose_destination(&self, principal: &ApiCredential, destination: CounterpartyDestination) -> OicResult<ConfigurationProposal> {
        self.authorize_institution(principal, Scope::Administer)?;
        let versions = self.destination_versions(&destination.destination_id)?;
        let newest = versions.last();
        if !destination.administrative_signatures.is_empty()
            || DestinationId::new(destination.destination_id.to_string()).is_none()
            || destination.version == 0
            || newest.is_some_and(|n| destination.version <= n.version)
            || !self.catalog.profiles.values().any(|p| p.network_id == destination.network_id)
            || destination.allowed_assets.iter().any(|a| self.asset(a).map_or(true, |asset| asset.network_id != destination.network_id))
            || destination.address_display.trim().is_empty()
            || destination.display_name.trim().is_empty()
        {
            return Err(OicError::invalid_request(
                "destination must be unsigned, newer than every enrolled version, on an enrolled network, and restricted to enrolled assets",
            ));
        }
        let diff = destination_diff(newest, &destination);
        let hash = destination_hash(&destination)?;
        self.new_proposal(principal, ConfigurationChange::Destination { destination, min_signatures: None }, hash, diff)
    }

    /// Every destination version signers accept: those whose hash the
    /// material enrollment in force lists, as the API holds them.
    pub fn enrolled_destinations(&self) -> OicResult<Vec<CounterpartyDestination>> {
        let Some(enrollment) = self.store.material_enrollment()? else { return Ok(Vec::new()) };
        let mut ids: std::collections::BTreeSet<DestinationId> = self.catalog.destinations.keys().map(|(id, _)| id.clone()).collect();
        ids.extend(self.store.records::<CounterpartyDestination>("destination")?.into_iter().map(|d| d.destination_id));
        let mut out = Vec::new();
        for id in ids {
            for d in self.destination_versions(&id)? {
                if enrollment.destinations.contains(&destination_hash(&d)?) {
                    out.push(d);
                }
            }
        }
        Ok(out)
    }

    /// Propose signing an enrolled destination version again, unchanged
    /// (`POST /v1/destinations/resign`, body `{"destination_id", "version"?, "min_signatures"}`),
    /// requiring `administer` on every vault. Its `destination_hash` stays
    /// the one the enrollment lists; the proposal stays `pending_approvals`
    /// until at least `min_signatures` of the roster in force signed, then
    /// replaces the stored copy's signatures at once (nothing widens). Use it
    /// before raising the roster's quorum, which signers accept only when the
    /// destinations they verify carry it, every enrolled version included.
    /// `version` picks the version, else the newest enrolled one is
    /// re-signed; `NotFound` when that version is not enrolled;
    /// `InvalidRequest` for `min_signatures` 0 or above the roster's size.
    ///
    /// Verify: `cargo test -p oic-service-api --test governance roster_quorum_rise`
    pub fn propose_destination_resign(&self, principal: &ApiCredential, request: DestinationResign) -> OicResult<ConfigurationProposal> {
        self.authorize_institution(principal, Scope::Administer)?;
        let admins = self.coordinator.authority().admin_roster()?.admin_keys.len();
        if request.min_signatures == 0 || usize::from(request.min_signatures) > admins {
            return Err(OicError::invalid_request(format!("min_signatures must be between 1 and the {admins} administrators in force")));
        }
        let current = self
            .enrolled_destinations()?
            .into_iter()
            .filter(|d| d.destination_id == request.destination_id && request.version.is_none_or(|v| d.version == v))
            .max_by_key(|d| d.version)
            .ok_or_else(|| OicError::new(ErrorCode::NotFound, "no enrolled version of this destination"))?;
        let mut next = current.clone();
        next.administrative_signatures.clear();
        let diff = ConfigDiff::from_entries(vec![DiffEntry {
            path: "administrative_signatures".into(),
            before: Some(format!("{} signatures", current.administrative_signatures.len())),
            after: Some(format!("at least {} signatures", request.min_signatures)),
            widens: false,
        }]);
        let hash = destination_hash(&next)?;
        // The hash stays the enrolled one, so the id names this round: the
        // signatures the stored copy carries and the requirement. Repeating
        // the request returns the same proposal; a completed round changes
        // the stored signatures, so the next round gets a new id.
        let round = domain_hash(domains::CONFIG_PROPOSAL, &("destination-resign", &hash, request.min_signatures, &current.administrative_signatures))?;
        let change = ConfigurationChange::Destination { destination: next, min_signatures: Some(request.min_signatures) };
        self.new_proposal_with_id(principal, proposal_id_for(&round), change, hash, diff)
    }

    /// Propose a policy bundle (`POST /v1/policies/proposals`), requiring
    /// `administer` on every vault.
    ///
    /// The bundle must name this institution and environment, carry an epoch
    /// newer than the active policy, and carry no signatures. Administrators
    /// sign `policy_hash`. The diff is against the active policy; the
    /// authority makes the final widening decision when the quorum is met.
    /// On a deployment with [`Catalog::mainnet_networks`], a bundle weaker
    /// than the mainnet floor for their assets is refused (`PolicyDenied`).
    /// Verify: `cargo test -p oic-service-api --test governance mainnet`.
    pub fn propose_policy(&self, principal: &ApiCredential, bundle: PolicyBundle) -> OicResult<ConfigurationProposal> {
        self.authorize_institution(principal, Scope::Administer)?;
        let authority = self.coordinator.authority();
        let config = authority.config();
        let active = authority.active_policy()?;
        if !bundle.administrative_signatures.is_empty() || bundle.institution_id != config.institution_id || bundle.environment_id != config.environment_id {
            return Err(OicError::invalid_request("policy must be unsigned and name this institution and environment"));
        }
        if bundle.policy_epoch <= authority.current_policy()?.0 {
            return Err(OicError::new(ErrorCode::StalePolicy, "policy epoch is not newer than the active policy"));
        }
        self.check_mainnet_floor(&bundle, None)?;
        let diff = policy_diff(active.as_ref(), &bundle);
        let hash = policy_hash(&bundle)?;
        self.new_proposal(principal, ConfigurationChange::Policy { bundle, min_signatures: None }, hash, diff)
    }

    /// Propose signing the active policy again, one epoch up and otherwise
    /// unchanged (`POST /v1/policies/resign`, body `{"min_signatures": n}`),
    /// requiring `administer` on every vault. It collects administrator
    /// signatures through approvals and stays `pending_approvals` until at
    /// least `min_signatures` of the roster in force count, then goes in
    /// force at once: nothing widens. Use it before raising the roster's
    /// quorum, which signers accept only when the policy they verify carries
    /// it. `InvalidRequest` for `min_signatures` 0 or above the roster's
    /// size; `StalePolicy` before a policy is active.
    ///
    /// Verify: `cargo test -p oic-service-api --test governance roster_quorum_rise`
    pub fn propose_policy_resign(&self, principal: &ApiCredential, request: crate::assets::EnrollmentResign) -> OicResult<ConfigurationProposal> {
        self.authorize_institution(principal, Scope::Administer)?;
        let authority = self.coordinator.authority();
        let admins = authority.admin_roster()?.admin_keys.len();
        if request.min_signatures == 0 || usize::from(request.min_signatures) > admins {
            return Err(OicError::invalid_request(format!("min_signatures must be between 1 and the {admins} administrators in force")));
        }
        let active = authority.active_policy()?.ok_or_else(|| OicError::new(ErrorCode::StalePolicy, "no active policy to re-sign"))?;
        let mut next = active.clone();
        next.policy_epoch = Epoch(active.policy_epoch.0.checked_add(1).ok_or_else(|| OicError::invalid_request("policy epoch exhausted"))?);
        next.administrative_signatures.clear();
        let diff = ConfigDiff::from_entries(vec![DiffEntry {
            path: "administrative_signatures".into(),
            before: Some(format!("{} signatures", active.administrative_signatures.len())),
            after: Some(format!("at least {} signatures", request.min_signatures)),
            widens: false,
        }]);
        let hash = policy_hash(&next)?;
        self.new_proposal(principal, ConfigurationChange::Policy { bundle: next, min_signatures: Some(request.min_signatures) }, hash, diff)
    }

    /// Propose a key ceremony (`POST /v1/recovery-ceremonies/proposals`),
    /// requiring `recover` on every vault with a wallet on that key.
    ///
    /// The key must be enrolled, the new participants distinct and nonempty,
    /// the threshold between 1 and their count, and the reason and recovery
    /// profile nonblank. Changing who controls a key always widens. The
    /// proposal records the enrolled key epoch as `key_epoch` and the vaults
    /// with a wallet on the key as `vaults` (a request naming others is
    /// `Conflict`); activation after the key moved to another epoch, or
    /// after a wallet in another vault joined or left the key, is rejected.
    pub fn propose_recovery_ceremony(&self, principal: &ApiCredential, mut ceremony: RecoveryCeremony) -> OicResult<ConfigurationProposal> {
        let vaults = self.key_vaults(&ceremony.key_id)?;
        for vault in &vaults {
            self.authorize(principal, vault, Scope::Recover)?;
        }
        let key = self.key(&ceremony.key_id)?;
        if ceremony.key_epoch.is_some_and(|e| e != key.key_epoch) {
            return Err(OicError::new(ErrorCode::Conflict, format!("key {} is enrolled at epoch {}", key.key_id, key.key_epoch.0)));
        }
        if ceremony.vaults.as_ref().is_some_and(|v| *v != vaults) {
            return Err(OicError::new(ErrorCode::Conflict, format!("the wallets on key {} are in vaults {vaults:?}", key.key_id)));
        }
        ceremony.key_epoch = Some(key.key_epoch);
        ceremony.vaults = Some(vaults.clone());
        let distinct: std::collections::BTreeSet<_> = ceremony.new_participants.iter().collect();
        if distinct.len() != ceremony.new_participants.len()
            || ceremony.new_threshold == 0
            || usize::from(ceremony.new_threshold) > ceremony.new_participants.len()
            || ceremony.reason.trim().is_empty()
            || ceremony.recovery_profile.trim().is_empty()
            || ceremony.replaced.as_ref().is_some_and(|r| ceremony.kind != RecoveryCeremonyKind::ShareReplacement || !ceremony.new_participants.contains(r))
        {
            return Err(OicError::invalid_request(
                "ceremony needs distinct participants, a threshold within them, a recovery profile, a reason, and `replaced` only for a share replacement among them",
            ));
        }
        let entry = |path: &str, before: String, after: String| DiffEntry { path: format!("keys[{}].{path}", key.key_id), before: Some(before), after: Some(after), widens: true };
        let mut entries = vec![entry("ceremony", "none".into(), format!("{:?}: {}", ceremony.kind, ceremony.reason))];
        if key.participants != ceremony.new_participants {
            entries.push(entry("participants", format!("{:?}", key.participants), format!("{:?}", ceremony.new_participants)));
        }
        if key.threshold != ceremony.new_threshold {
            entries.push(entry("threshold", key.threshold.to_string(), ceremony.new_threshold.to_string()));
        }
        if key.recovery_profile != ceremony.recovery_profile {
            entries.push(entry("recovery_profile", key.recovery_profile.clone(), ceremony.recovery_profile.clone()));
        }
        if let Some(replaced) = &ceremony.replaced {
            entries.push(entry("replaced_share", "held".into(), format!("{replaced} repaired")));
        }
        let hash = domain_hash(domains::CONFIG_PROPOSAL, &("recovery-ceremony", &ceremony))?;
        self.new_proposal(principal, ConfigurationChange::RecoveryCeremony { ceremony }, hash, ConfigDiff { entries, direction: ChangeDirection::Widening })
    }

    /// Propose retiring every active approval credential of one person
    /// (`POST /v1/approval-credentials/retirements`), requiring `administer`
    /// on every vault. Returns one narrowing proposal per credential, so it
    /// applies as soon as the administrative quorum signs; `NotFound` when
    /// the person has no active credential, `InvalidRequest` for a blank
    /// reason. Proposing again returns the same proposals.
    pub fn propose_approver_retirement(&self, principal: &ApiCredential, request: ApproverRetirement) -> OicResult<Vec<ConfigurationProposal>> {
        self.authorize_institution(principal, Scope::Administer)?;
        if request.reason.trim().is_empty() {
            return Err(OicError::invalid_request("a retirement needs a reason"));
        }
        let authority = self.coordinator.authority();
        let config = authority.config();
        let mut proposals = Vec::new();
        for (credential_id, enrolled) in authority.approval_enrollments()? {
            if enrolled.person_id != request.person_id || enrolled.credential.is_none() {
                continue;
            }
            let change = CredentialChange {
                institution_id: config.institution_id.clone(),
                environment_id: config.environment_id.clone(),
                credential_id: credential_id.clone(),
                previous_change: enrolled.commit_sequence,
                credential: None,
            };
            let diff = ConfigDiff {
                entries: vec![DiffEntry {
                    path: format!("approval_credentials[{credential_id}]"),
                    before: Some(format!("active for {}", request.person_id)),
                    after: Some(format!("retired: {}", request.reason.trim())),
                    widens: false,
                }],
                direction: ChangeDirection::Narrowing,
            };
            let hash = change.hash()?;
            proposals.push(self.new_proposal(principal, ConfigurationChange::ApprovalCredential { change }, hash, diff)?);
        }
        if proposals.is_empty() {
            return Err(missing("active approval credential for this person"));
        }
        Ok(proposals)
    }

    /// Propose enrolling an approval passkey
    /// (`POST /v1/approval-credentials/enrollments`), requiring `administer`
    /// on every vault. Returns the proposals still to be signed, in order (see
    /// [`ApproverEnrollment`]). `InvalidRequest` for a key that is not a
    /// passkey or a bad label or raw id; `Conflict` when the credential id is
    /// already enrolled, retired, or requested with other content.
    ///
    /// Verify: `cargo test -p oic-service-api --test governance approval_passkey`
    pub fn propose_approver_enrollment(&self, principal: &ApiCredential, request: ApproverEnrollment) -> OicResult<Vec<ConfigurationProposal>> {
        self.authorize_institution(principal, Scope::Administer)?;
        request.credential.validate()?;
        if !matches!(request.credential.verifying_key, ApproverKey::WebAuthn { .. }) {
            return Err(OicError::invalid_request("only a passkey can be enrolled here"));
        }
        if request.raw_credential_id.is_empty() || request.raw_credential_id.len() > MAX_RAW_CREDENTIAL_ID {
            return Err(OicError::invalid_request("raw credential id must be 1 to 1023 bytes"));
        }
        let label = request.label.trim();
        if label.is_empty() || label != request.label || label.len() > MAX_KEY_LABEL || label.chars().any(char::is_control) {
            return Err(OicError::invalid_request("name the key in 1 to 64 plain characters"));
        }
        let credential = &request.credential;
        let id = &credential.credential_id;
        let authority = self.coordinator.authority();
        if authority.approval_enrollments()?.contains_key(id) {
            return Err(OicError::new(ErrorCode::Conflict, "this approval key is already enrolled or was retired"));
        }
        let trust = self.current_signer_trust()?;
        let listed = trust.governance.approvers.iter().find(|a| &a.credential_id == id);
        if listed.is_some_and(|a| a != credential) || self.store.insert_record(APPROVER_PASSKEY, id.as_str(), &request)? != request {
            return Err(OicError::new(ErrorCode::Conflict, "this approval key was requested with other content"));
        }
        let mut proposals = Vec::new();
        if listed.is_none() {
            let mut next = trust.successor()?;
            next.governance.approvers.push(credential.clone());
            proposals.push(self.propose_signer_trust(principal, next)?);
        }
        let config = authority.config();
        let change = CredentialChange {
            institution_id: config.institution_id.clone(),
            environment_id: config.environment_id.clone(),
            credential_id: id.clone(),
            previous_change: 0,
            credential: Some(credential.clone()),
        };
        let diff = ConfigDiff {
            entries: vec![DiffEntry {
                path: format!("approval_credentials[{id}]"),
                before: None,
                after: Some(format!("{label}, a passkey of {}", credential.person_id)),
                widens: true,
            }],
            direction: ChangeDirection::Widening,
        };
        let hash = change.hash()?;
        proposals.push(self.new_proposal(principal, ConfigurationChange::ApprovalCredential { change }, hash, diff)?);
        Ok(proposals)
    }

    /// The passkeys that can approve now (`GET /v1/approval-credentials`),
    /// requiring `read`: enrolled in the authority and listed in the signers'
    /// trust configuration.
    pub fn approver_passkeys(&self, _principal: &ApiCredential) -> OicResult<Vec<ApproverPasskey>> {
        let trusted = self.current_signer_trust()?.governance.approvers;
        let requests: Vec<ApproverEnrollment> = self.store.records(APPROVER_PASSKEY)?;
        let active = self.coordinator.authority().approval_credentials()?.unwrap_or_default();
        Ok(requests
            .into_iter()
            .filter(|r| active.contains(&r.credential) && trusted.contains(&r.credential))
            .filter_map(|r| match r.credential.verifying_key {
                ApproverKey::WebAuthn { rp_id, .. } => Some(ApproverPasskey {
                    credential_id: r.credential.credential_id,
                    person_id: r.credential.person_id,
                    label: r.label,
                    raw_credential_id: r.raw_credential_id,
                    rp_id,
                    role: r.credential.role,
                }),
                ApproverKey::Ed25519(_) => None,
            })
            .collect())
    }

    pub(crate) fn key(&self, key_id: &KeyId) -> OicResult<KeyDescriptor> {
        let key = match self.catalog.keys.get(key_id) {
            Some(k) => k.clone(),
            None => self.store.records::<EnrolledWallet>("wallet")?.into_iter().find(|e| &e.key.key_id == key_id).map(|e| e.key).ok_or_else(|| missing("key"))?,
        };
        self.newest_epoch(key)
    }

    /// The vaults of every wallet on `key_id` and on the super wallet user
    /// keys on it, which a refresh, repair or key enrollment of `key_id`
    /// moves with it.
    pub(crate) fn key_vaults(&self, key_id: &KeyId) -> OicResult<Vec<VaultId>> {
        let mut keys: std::collections::BTreeSet<KeyId> = self.user_keys_on(key_id)?.into_iter().map(|k| k.key_id).collect();
        keys.insert(key_id.clone());
        let mut vaults: Vec<VaultId> = self.catalog.wallets.values().filter(|w| keys.contains(&w.key_id)).map(|w| w.vault_id.clone()).collect();
        vaults.extend(self.store.records::<EnrolledWallet>("wallet")?.into_iter().filter(|e| keys.contains(&e.wallet.key_id)).map(|e| e.wallet.vault_id));
        vaults.sort();
        vaults.dedup();
        if vaults.is_empty() {
            return Err(missing("no wallet uses this key"));
        }
        Ok(vaults)
    }

    /// Vaults whose access governs a proposal; `None` means institution-wide.
    fn proposal_vaults(&self, change: &ConfigurationChange) -> OicResult<Option<Vec<VaultId>>> {
        Ok(match change {
            ConfigurationChange::Destination { .. }
            | ConfigurationChange::Policy { .. }
            | ConfigurationChange::ApprovalCredential { .. }
            | ConfigurationChange::Asset { .. }
            | ConfigurationChange::Enrollment { .. }
            | ConfigurationChange::SignerTrust { .. }
            | ConfigurationChange::ApiCredential { .. }
            | ConfigurationChange::AdminRoster { .. }
            | ConfigurationChange::Reanchor { .. } => None,
            ConfigurationChange::Wallet { wallet, .. } => Some(vec![wallet.vault_id.clone()]),
            ConfigurationChange::RecoveryCeremony { ceremony } => Some(self.key_vaults(&ceremony.key_id)?),
            ConfigurationChange::KeyEnrollment { key, .. } => Some(self.key_vaults(&key.key_id)?),
        })
    }

    fn authorize_proposal(&self, principal: &ApiCredential, proposal: &ConfigurationProposal, scope: Scope) -> OicResult<()> {
        match self.proposal_vaults(&proposal.change)? {
            None => self.authorize_institution(principal, scope),
            Some(vaults) => vaults.iter().try_for_each(|v| self.authorize(principal, v, scope)),
        }
    }

    pub(crate) fn new_proposal(&self, principal: &ApiCredential, change: ConfigurationChange, signed_hash: Hash32, diff: ConfigDiff) -> OicResult<ConfigurationProposal> {
        self.new_proposal_with_id(principal, proposal_id_for(&signed_hash), change, signed_hash, diff)
    }

    /// [`Self::new_proposal`] under `proposal_id`, for a change whose
    /// `signed_hash` alone does not name it, such as a re-signing.
    pub(crate) fn new_proposal_with_id(&self, principal: &ApiCredential, proposal_id: String, change: ConfigurationChange, signed_hash: Hash32, diff: ConfigDiff) -> OicResult<ConfigurationProposal> {
        let proposal = ConfigurationProposal {
            proposal_id,
            change,
            signed_hash,
            diff,
            proposed_by: principal.credential_id.clone(),
            proposed_at: self.clock.now(),
            signatures: vec![],
            state: ProposalState::PendingApprovals,
        };
        let stored = self.store.insert_record("proposal", &proposal.proposal_id, &proposal)?;
        if stored.change != proposal.change {
            return Err(OicError::new(ErrorCode::Conflict, "proposal id collision"));
        }
        Ok(stored)
    }

    /// Read a configuration proposal (`GET /v1/configuration-proposals/{id}`)
    /// with `read` access to the vaults it governs (every vault for
    /// destinations and policies). `NotFound` when absent.
    pub fn configuration_proposal(&self, principal: &ApiCredential, id: &str) -> OicResult<ConfigurationProposal> {
        let proposal: ConfigurationProposal = self.store.record("proposal", id)?.ok_or_else(|| missing("configuration proposal"))?;
        self.authorize_proposal(principal, &proposal, Scope::Read)?;
        Ok(proposal)
    }

    /// Every configuration proposal in any state, oldest first, without an
    /// access check: for a deployment that lists what waits for signatures.
    pub fn configuration_proposal_records(&self) -> OicResult<Vec<ConfigurationProposal>> {
        let mut out: Vec<ConfigurationProposal> = self.store.records("proposal")?;
        out.sort_by(|a, b| (a.proposed_at, &a.proposal_id).cmp(&(b.proposed_at, &b.proposal_id)));
        Ok(out)
    }

    /// Add one administrator's signature over `signed_hash`
    /// (`POST /v1/configuration-proposals/{id}/approvals`), requiring
    /// `administer` on the governed vaults, then advance the proposal.
    ///
    /// The signature must verify under an administrator of the admin roster
    /// in force, or for a roster proposal also under one the proposed roster
    /// names (`InvalidSignature` otherwise). The same signature again is idempotent;
    /// a different signature from a credential that already signed is
    /// `Conflict`. Once the quorum is met the change activates or is
    /// scheduled, as returned in `state`.
    pub fn approve_configuration(&self, principal: &ApiCredential, id: &str, signature: CredentialSignature) -> OicResult<ConfigurationProposal> {
        // The signature is appended under the lock that advancing holds: an
        // append landing while a step puts the change in force would make
        // that step's proposal write fail after the authority committed.
        let _serial = GOVERNANCE_WRITES.lock();
        let old = self.configuration_proposal(principal, id)?;
        self.authorize_proposal(principal, &old, Scope::Administer)?;
        let admin_keys = match &old.change {
            ConfigurationChange::AdminRoster { roster } => self.admin_roster_signers(roster)?,
            // Signers check enrollments, policies and destinations against
            // the roster they will hold too, so a scheduled roster's
            // administrators count; the quorum in force is still counted
            // over the roster in force alone.
            ConfigurationChange::Asset { .. }
            | ConfigurationChange::Enrollment { .. }
            | ConfigurationChange::KeyEnrollment { .. }
            | ConfigurationChange::Policy { .. }
            | ConfigurationChange::Destination { .. } => {
                self.enrollment_signers()?
            }
            _ => self.coordinator.authority().admin_roster()?.admin_keys,
        };
        if count_quorum_signatures(&old.signed_hash.0, std::slice::from_ref(&signature), &admin_keys) != 1 {
            return Err(OicError::invalid_signature("not a valid administrator signature over this proposal"));
        }
        let mut new = old.clone();
        match old.signatures.iter().find(|s| s.credential_id == signature.credential_id) {
            Some(s) if s == &signature => {}
            Some(_) => return Err(OicError::new(ErrorCode::Conflict, "administrator already signed this proposal")),
            None => {
                if old.state != ProposalState::PendingApprovals {
                    return Err(OicError::resource_conflict("proposal is no longer collecting signatures"));
                }
                new.signatures.push(signature);
                self.store.replace_record("proposal", id, &old, &new)?;
            }
        }
        self.advance_locked(new)
    }

    /// Apply a scheduled change whose delay has passed
    /// (`POST /v1/configuration-proposals/{id}/activate`), requiring
    /// `administer` on the governed vaults. Also retries applying a proposal
    /// whose quorum is met but whose authority call failed transiently.
    /// Returns `PolicyDenied` before `activates_at` and `ApprovalRequired`
    /// below quorum; an already active proposal is returned unchanged.
    pub fn activate_configuration(&self, principal: &ApiCredential, id: &str) -> OicResult<ConfigurationProposal> {
        let proposal = self.configuration_proposal(principal, id)?;
        self.authorize_proposal(principal, &proposal, Scope::Administer)?;
        let advanced = self.advance(proposal)?;
        match &advanced.state {
            ProposalState::PendingApprovals => Err(OicError::new(ErrorCode::ApprovalRequired, "administrative quorum not met")),
            ProposalState::Scheduled { activates_at } => Err(OicError::policy_denied(format!("widening change activates at {}", activates_at.0))),
            _ => Ok(advanced),
        }
    }

    /// Put in force every scheduled signer trust proposal whose delay has
    /// passed, without an access check: for a deployment that hands signed
    /// configurations to its signers, so the API's configuration in force
    /// moves when theirs does and a competing proposal at the same epoch is
    /// refused instead of replacing what the signers already hold. Call it
    /// before handing configurations to signers.
    pub fn activate_due_signer_trust(&self) -> OicResult<()> {
        let now = self.clock.now();
        for p in self.signer_trust_proposal_records()? {
            if matches!(p.state, ProposalState::Scheduled { activates_at } if activates_at <= now) {
                self.advance(p)?;
            }
        }
        Ok(())
    }

    /// Put in force every scheduled admin roster proposal whose delay has
    /// passed, without an access check, as [`Self::activate_due_signer_trust`]
    /// does for signer trust: call it before handing rosters to signers.
    pub fn activate_due_admin_roster(&self) -> OicResult<()> {
        let now = self.clock.now();
        for p in self.admin_roster_proposal_records()? {
            if matches!(p.state, ProposalState::Scheduled { activates_at } if activates_at <= now) {
                self.advance(p)?;
            }
        }
        Ok(())
    }

    /// Move a proposal forward as far as it can go now and persist each step.
    ///
    /// Holds [`GOVERNANCE_WRITES`] throughout: a policy or destination is
    /// checked against the signer governance in force and then installed,
    /// and a signer trust change scheduled or put in force between the two
    /// would leave in force a change the signers refuse. Starts from the
    /// stored proposal, which may have gained signatures since `proposal`
    /// was read.
    fn advance(&self, proposal: ConfigurationProposal) -> OicResult<ConfigurationProposal> {
        let _serial = GOVERNANCE_WRITES.lock();
        let stored = self.store.record("proposal", &proposal.proposal_id)?.ok_or_else(|| OicError::internal("configuration proposal vanished"))?;
        self.advance_locked(stored)
    }

    /// [`Self::advance`] for a caller holding [`GOVERNANCE_WRITES`] that
    /// read `proposal` under it.
    fn advance_locked(&self, proposal: ConfigurationProposal) -> OicResult<ConfigurationProposal> {
        let authority = self.coordinator.authority();
        let now = self.clock.now();
        let next = match &proposal.state {
            ProposalState::PendingApprovals => {
                // Signer trust: the signers' delay. Roster: both quorums.
                match &proposal.change {
                    ConfigurationChange::SignerTrust { config, min_signatures } => return self.advance_signer_trust(proposal.clone(), config, *min_signatures, now),
                    ConfigurationChange::AdminRoster { roster } => return self.advance_admin_roster(proposal.clone(), roster, now),
                    _ => {}
                }
                let roster = authority.admin_roster()?;
                if count_quorum_signatures(&proposal.signed_hash.0, &proposal.signatures, &roster.admin_keys) < usize::from(roster.admin_quorum) {
                    return Ok(proposal);
                }
                // Signers verify policies and destinations against their own
                // governance: keep collecting until that quorum is met too.
                if matches!(proposal.change, ConfigurationChange::Policy { .. } | ConfigurationChange::Destination { .. })
                    && !self.signer_quorums_met(&proposal.signed_hash, &proposal.signatures)?
                {
                    return Ok(proposal);
                }
                match &proposal.change {
                    // A re-signing waits for every signature it asked for.
                    ConfigurationChange::Policy { min_signatures: Some(n), .. } | ConfigurationChange::Destination { min_signatures: Some(n), .. }
                        if count_quorum_signatures(&proposal.signed_hash.0, &proposal.signatures, &roster.admin_keys) < usize::from(*n) =>
                    {
                        return Ok(proposal);
                    }
                    ConfigurationChange::Policy { bundle, .. } => {
                        // Mainnet tokens enrolled since the proposal count too.
                        if let Err(e) = self.check_mainnet_floor(bundle, None) {
                            return self.settle(proposal, ProposalState::Rejected { reason: e.detail });
                        }
                        let mut signed = bundle.clone();
                        signed.administrative_signatures = proposal.signatures.clone();
                        match authority.propose_policy(&signed) {
                            Ok(PolicyChangeOutcome::Activated { commit_sequence }) => {
                                self.policy_activated(bundle, now)?;
                                ProposalState::Active { at: now, commit_sequence: Some(commit_sequence) }
                            }
                            Ok(PolicyChangeOutcome::Scheduled { activates_at, .. }) => ProposalState::Scheduled { activates_at },
                            Err(e) if is_final(&e) => ProposalState::Rejected { reason: e.to_string() },
                            Err(e) => return Err(e),
                        }
                    }
                    // A re-signing waits for every signature it asked for.
                    ConfigurationChange::Enrollment { min_signatures, .. }
                        if count_quorum_signatures(&proposal.signed_hash.0, &proposal.signatures, &self.enrollment_signers()?) < usize::from(*min_signatures) =>
                    {
                        return Ok(proposal);
                    }
                    ConfigurationChange::Asset { enrollment, .. } | ConfigurationChange::Enrollment { enrollment, .. } | ConfigurationChange::KeyEnrollment { enrollment, .. } if {
                        // Signers check the enrollment against their own
                        // governance, and any scheduled for them: it waits
                        // for those quorums too.
                        let mut signed = enrollment.clone();
                        signed.administrative_signatures = proposal.signatures.clone();
                        // A storage error is returned, never taken as
                        // a met quorum.
                        match self.check_signer_quorums_for(&signed) {
                            Ok(_) => false,
                            Err(e) if e.code == ErrorCode::InvalidSignature => true,
                            Err(e) => return Err(e),
                        }
                    } =>
                    {
                        return Ok(proposal);
                    }
                    _ => {
                        let delay = authority.active_policy()?.map_or(0, |p| p.privilege_expansion_delay_seconds);
                        if proposal.diff.direction == ChangeDirection::Narrowing || delay == 0 {
                            // Persists the proposal itself, with the enrollment.
                            if let ConfigurationChange::Enrollment { enrollment, .. } = &proposal.change {
                                return self.activate_enrollment(proposal.clone(), enrollment, now);
                            }
                            self.apply(&proposal, now)?
                        } else {
                            ProposalState::Scheduled { activates_at: UnixSeconds(now.0.checked_add(delay).ok_or_else(|| OicError::invalid_request("delay overflows"))?) }
                        }
                    }
                }
            }
            ProposalState::Scheduled { activates_at } if now >= *activates_at => match &proposal.change {
                ConfigurationChange::Policy { bundle, .. } => {
                    let scheduled = authority.scheduled_policy()?;
                    if scheduled.as_ref().map(|s| s.policy_hash) != Some(proposal.signed_hash) {
                        ProposalState::Rejected { reason: "a newer policy superseded this scheduled change".into() }
                    } else if !self.signer_quorums_met(&proposal.signed_hash, &proposal.signatures)? {
                        // Signer governance changed during the delay: the
                        // signers would refuse this policy.
                        ProposalState::Rejected { reason: "the signer governance in force no longer carries a quorum of this policy's signatures".into() }
                    } else {
                        match authority.activate_scheduled_policy() {
                            Ok(seq) => {
                                self.policy_activated(bundle, now)?;
                                ProposalState::Active { at: now, commit_sequence: Some(seq) }
                            }
                            Err(e) if is_final(&e) => ProposalState::Rejected { reason: e.to_string() },
                            Err(e) => return Err(e),
                        }
                    }
                }
                // Persists the proposal itself, with the configuration.
                ConfigurationChange::SignerTrust { .. } => return self.apply_signer_trust(proposal, now),
                ConfigurationChange::AdminRoster { roster } => {
                    let roster = oic_signer::AdminRoster::clone(roster);
                    return self.activate_admin_roster(proposal, &roster, now);
                }
                // A roster change during the delay may have removed a signer
                // or raised the quorum: recheck against the roster in force,
                // as the signers will.
                _ => {
                    let roster = authority.admin_roster()?;
                    let signer_side = !matches!(proposal.change, ConfigurationChange::Destination { .. }) || self.signer_quorums_met(&proposal.signed_hash, &proposal.signatures)?;
                    if count_quorum_signatures(&proposal.signed_hash.0, &proposal.signatures, &roster.admin_keys) < usize::from(roster.admin_quorum) || !signer_side {
                        ProposalState::Rejected { reason: format!("the admin roster in force (epoch {}) no longer carries a quorum of this change's signatures", roster.roster_epoch.0) }
                    } else if let ConfigurationChange::Enrollment { enrollment, .. } = &proposal.change {
                        // Persists the proposal itself, with the enrollment.
                        return self.activate_enrollment(proposal.clone(), enrollment, now);
                    } else {
                        self.apply(&proposal, now)?
                    }
                }
            },
            _ => return Ok(proposal),
        };
        self.settle(proposal, next)
    }

    /// Persist `proposal` moved to `state`.
    pub(crate) fn settle(&self, proposal: ConfigurationProposal, state: ProposalState) -> OicResult<ConfigurationProposal> {
        let mut new = proposal.clone();
        new.state = state;
        self.store.replace_record("proposal", &proposal.proposal_id, &proposal, &new)?;
        Ok(new)
    }

    fn policy_activated(&self, bundle: &PolicyBundle, now: UnixSeconds) -> OicResult<()> {
        self.reconciler.record_configuration_activated(LifecycleEventKind::PolicyActivated { policy_id: bundle.policy_id.clone(), policy_epoch: bundle.policy_epoch }, now)
    }

    /// Put a non-policy change in force; the caller persists the state.
    fn apply(&self, proposal: &ConfigurationProposal, now: UnixSeconds) -> OicResult<ProposalState> {
        match &proposal.change {
            ConfigurationChange::Reanchor { reanchor } => return self.activate_reanchor(reanchor, now),
            ConfigurationChange::Destination { destination, min_signatures: Some(_) } => {
                let _serial = crate::admin_roster::ROSTER_WRITES.lock();
                // A re-signing: the same version, now with more signatures.
                let mut signed = destination.clone();
                signed.administrative_signatures = proposal.signatures.clone();
                let id = destination_record_id(&signed.destination_id, signed.version);
                let stored = self.store.insert_record("destination", &id, &signed)?;
                if stored != signed {
                    if destination_hash(&stored)? != proposal.signed_hash {
                        return Ok(ProposalState::Rejected { reason: "another destination is stored under this version".into() });
                    }
                    self.store.replace_record("destination", &id, &stored, &signed)?;
                }
            }
            ConfigurationChange::Destination { destination, min_signatures: None } => {
                let _serial = crate::admin_roster::ROSTER_WRITES.lock();
                let mut signed = destination.clone();
                signed.administrative_signatures = proposal.signatures.clone();
                let id = destination_record_id(&signed.destination_id, signed.version);
                if self.store.insert_record("destination", &id, &signed)? != signed {
                    return Ok(ProposalState::Rejected { reason: "another proposal enrolled this destination version".into() });
                }
                self.reconciler.record_configuration_activated(
                    LifecycleEventKind::DestinationActivated { destination_id: signed.destination_id.clone(), version: signed.version },
                    now,
                )?;
            }
            ConfigurationChange::Wallet { wallet, .. } => {
                let old: EnrolledWallet = self.store.record("wallet", wallet.chain_wallet_id.as_str())?.ok_or_else(|| missing("wallet enrollment"))?;
                if old.proposal_id != proposal.proposal_id {
                    return Ok(ProposalState::Rejected { reason: "wallet id enrolled by another proposal".into() });
                }
                let mut new = old.clone();
                new.wallet.active = true;
                if old != new {
                    self.store.replace_record("wallet", wallet.chain_wallet_id.as_str(), &old, &new)?;
                }
            }
            ConfigurationChange::RecoveryCeremony { ceremony } => {
                let key = self.key(&ceremony.key_id)?;
                // Separately provisioned tooling also runs only on the epoch
                // the administrators approved.
                if let Err(e) = check_bound_epoch(&key, ceremony) {
                    return Ok(ProposalState::Rejected { reason: e.detail });
                }
                // Under GOVERNANCE_WRITES, which wallet enrollment also takes:
                // the ceremony opens only for the vaults the administrators
                // and the proposer's `recover` scope covered.
                let vaults = self.key_vaults(&ceremony.key_id)?;
                if ceremony.vaults.as_ref() != Some(&vaults) {
                    return Ok(ProposalState::Rejected { reason: format!("the wallets on key {} are now in vaults {vaults:?}, not those the proposal covered; propose again", ceremony.key_id) });
                }
                if let Some(runner) = &self.ceremonies {
                    let open = match recovery_ceremony_open(&proposal.proposal_id, &key, ceremony, now) {
                        Ok(open) => open,
                        Err(e) => return Ok(ProposalState::Rejected { reason: e.detail }),
                    };
                    match runner.open(open) {
                        Ok(()) => {}
                        Err(e) if is_final(&e) || e.code == ErrorCode::Conflict => return Ok(ProposalState::Rejected { reason: e.to_string() }),
                        Err(e) => return Err(e),
                    }
                }
            }
            ConfigurationChange::ApiCredential { change } => return self.apply_api_credential(proposal, change, now),
            ConfigurationChange::Asset { asset, enrollment } => return self.activate_asset(proposal, asset, enrollment, now),
            ConfigurationChange::KeyEnrollment { key, enrollment, ceremony_id } => return self.activate_key(proposal, key, enrollment, ceremony_id, now),
            ConfigurationChange::Enrollment { .. } => return Err(OicError::internal("enrollment re-signings are put in force by activate_enrollment")),
            ConfigurationChange::SignerTrust { .. } => return Err(OicError::internal("signer trust proposals are put in force by apply_signer_trust")),
            ConfigurationChange::AdminRoster { .. } => return Err(OicError::internal("admin roster proposals are put in force by the authority")),
            ConfigurationChange::ApprovalCredential { change } => {
                let authority = self.coordinator.authority();
                // A retry after a lost acknowledgement: the authority already
                // made the change, so record that instead of replaying one
                // whose `previous_change` is now stale.
                if let Some(done) = authority.approval_enrollments()?.get(&change.credential_id) {
                    if done.credential == change.credential && done.commit_sequence > change.previous_change {
                        return Ok(ProposalState::Active { at: now, commit_sequence: Some(done.commit_sequence) });
                    }
                }
                // Signers refuse a grant from a key they do not list, after
                // the transfer was approved, so they learn of the key first.
                if let Some(credential) = &change.credential {
                    if !self.current_signer_trust()?.governance.approvers.contains(credential) {
                        return Err(OicError::new(ErrorCode::Conflict, "put the signer trust change for this approval key in force first"));
                    }
                }
                return match authority.change_credential(change.clone(), proposal.signatures.clone()) {
                    Ok(seq) => Ok(ProposalState::Active { at: now, commit_sequence: Some(seq) }),
                    Err(e) if is_final(&e) => Ok(ProposalState::Rejected { reason: e.to_string() }),
                    Err(e) => Err(e),
                };
            }
            ConfigurationChange::Policy { .. } => return Err(OicError::internal("policy changes apply through the authority")),
        }
        Ok(ProposalState::Active { at: now, commit_sequence: None })
    }

    /// Freeze new issuance for one vault (`POST /v1/vaults/{id}/freeze`),
    /// requiring `recover` on the vault and a designated responder's signature
    /// over [`Self::freeze_proposal`] for `FreezeScope::Vault` (see
    /// [`FreezeRequest`]).
    ///
    /// How to use: the responder signs `freeze_proposal(scope, by, reason).hash()`
    /// with the key the authority lists in `freeze_responders` and posts
    /// `{by, reason, signature}`. The returned [`FreezeReceipt`] names the
    /// freeze's commit sequence and the `unfreeze_hash` administrators sign
    /// to lift it with [`Self::unfreeze`]. A freeze never retracts issuance
    /// committed before it. A blank reason is `InvalidRequest`; a signature
    /// from anyone but a designated responder is `InvalidSignature`. See the
    /// `freeze_halt_and_unfreeze_over_http` test in `tests/governance.rs`.
    pub fn freeze_vault(&self, principal: &ApiCredential, vault_id: &VaultId, request: FreezeRequest) -> OicResult<FreezeReceipt> {
        self.authorize(principal, vault_id, Scope::Recover)?;
        self.vault(vault_id)?;
        self.freeze(FreezeScope::Vault { vault_id: vault_id.clone() }, request)
    }

    /// Halt new issuance in every vault (`POST /v1/halt`): a global freeze,
    /// requiring `recover` on every vault and a designated responder's
    /// signature over [`Self::freeze_proposal`] for `FreezeScope::Global`.
    /// Otherwise as [`Self::freeze_vault`]; lift it with [`Self::unfreeze`]
    /// and `FreezeScope::Global`.
    pub fn halt(&self, principal: &ApiCredential, request: FreezeRequest) -> OicResult<FreezeReceipt> {
        self.authorize_institution(principal, Scope::Recover)?;
        self.freeze(FreezeScope::Global, request)
    }

    fn freeze(&self, scope: FreezeScope, request: FreezeRequest) -> OicResult<FreezeReceipt> {
        if request.reason.trim().is_empty() {
            return Err(OicError::invalid_request("freeze reason is required"));
        }
        let authority = self.coordinator.authority();
        let commit_sequence = authority.freeze(scope.clone(), request.by, &request.reason, &request.signature)?;
        Ok(FreezeReceipt { unfreeze_hash: self.unfreeze_proposal(&scope, commit_sequence).hash()?, scope, commit_sequence })
    }

    /// Lift a vault freeze (`POST /v1/vaults/{id}/unfreeze`) or the global
    /// halt (`POST /v1/halt/lift`) with the administrative quorum's
    /// signatures over the `unfreeze_hash` the freeze returned.
    ///
    /// Requires `administer` on the vault, or on every vault for the halt.
    /// Signatures over an older freeze's hash do not lift a later freeze.
    /// Returns the authority's commit sequence; `NotFound` when the scope is
    /// not frozen and `InvalidSignature` below quorum.
    pub fn unfreeze(&self, principal: &ApiCredential, scope: FreezeScope, signatures: Vec<CredentialSignature>) -> OicResult<u64> {
        match &scope {
            FreezeScope::Vault { vault_id } => self.authorize(principal, vault_id, Scope::Administer)?,
            FreezeScope::Global => self.authorize_institution(principal, Scope::Administer)?,
        }
        self.coordinator.authority().unfreeze(scope, &signatures)
    }

    /// Freezes in force (`GET /v1/freezes`): the global halt, if any, then
    /// each frozen vault the caller may read, ordered by vault id. Needs
    /// `read` on at least one vault; frozen vaults outside the caller's
    /// scope are left out. Each entry carries its commit point and the
    /// `unfreeze_hash` the administrative quorum signs to lift it. See the
    /// `freeze_halt_and_unfreeze_over_http` test in `tests/governance.rs`.
    pub fn freezes(&self, principal: &ApiCredential) -> OicResult<Vec<FreezeView>> {
        let state = self.coordinator.authority().store().read(|s| s.freeze.clone())?;
        let view = |scope: FreezeScope, r: &oic_authorization_state::FreezeRecord| -> OicResult<FreezeView> {
            Ok(FreezeView { unfreeze_hash: self.unfreeze_proposal(&scope, r.at_commit_sequence).hash()?, scope, at_commit_sequence: r.at_commit_sequence, by: r.by.clone(), reason: r.reason.clone() })
        };
        let mut out = Vec::new();
        let mut readable = false;
        for vault_id in self.vaults()?.keys() {
            if self.authorize(principal, vault_id, Scope::Read).is_ok() {
                readable = true;
                if let Some(r) = state.frozen_vaults.get(vault_id) {
                    out.push(view(FreezeScope::Vault { vault_id: vault_id.clone() }, r)?);
                }
            }
        }
        if !readable {
            return Err(OicError::scope("credential reads no vault"));
        }
        if let Some(r) = &state.global_freeze {
            out.insert(0, view(FreezeScope::Global, r)?);
        }
        Ok(out)
    }

    /// The exact `FreezeProposal` a responder signs, so clients and tests
    /// sign the bytes the authority verifies.
    pub fn freeze_proposal(&self, scope: FreezeScope, by: &CredentialId, reason: &str) -> FreezeProposal {
        let config = self.coordinator.authority().config();
        FreezeProposal::new(config.institution_id.clone(), config.environment_id.clone(), scope, by.clone(), reason)
    }

    fn unfreeze_proposal(&self, scope: &FreezeScope, freeze_commit_sequence: u64) -> UnfreezeProposal {
        let config = self.coordinator.authority().config();
        UnfreezeProposal::new(config.institution_id.clone(), config.environment_id.clone(), scope.clone(), freeze_commit_sequence)
    }

    /// Post an administrator-signed journal correction
    /// (`POST /v1/reconciliation/corrections`), requiring `reconcile` on the
    /// wallet's vault. Returns the new journal entry id; the reconciler's
    /// errors (signature quorum, scope, stale checkpoint) propagate.
    pub fn correct_journal(&self, principal: &ApiCredential, request: CorrectionRequest) -> OicResult<JournalEntryId> {
        let (wallet, _) = self.wallet(&request.correction.chain_wallet_id)?;
        self.authorize(principal, &wallet.vault_id, Scope::Reconcile)?;
        self.reconciler.resolve_difference(&request.correction, &request.signatures, self.coordinator.authority(), self.clock.now())
    }
}

/// Errors that mean a quorum-signed change can never apply as proposed.
pub(crate) fn is_final(e: &OicError) -> bool {
    matches!(e.code, ErrorCode::StalePolicy | ErrorCode::InvalidSignature | ErrorCode::ScopeMismatch | ErrorCode::InvalidRequest | ErrorCode::PolicyDenied)
}

/// `wallet` signing with `key`: a key-enrollment proposal moves every wallet
/// on the key to the key's new epoch.
fn at_key_epoch(mut wallet: ChainWallet, key: KeyDescriptor) -> (ChainWallet, KeyDescriptor) {
    wallet.key_epoch = key.key_epoch;
    (wallet, key)
}
