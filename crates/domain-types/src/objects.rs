//! Core security objects (RFC 0001 §3.1). Every object here is chain-neutral.
//! Chain-specific detail lives behind `Bytes` fields whose decoding is owned by
//! the pinned adapter and whose canonical hash is committed in the envelope.
//!
//! How to use it: the objects follow the authorization path. An [`Intent`]
//! is built into a [`Candidate`], verified into a [`VerifiedOperation`],
//! evaluated against a [`PolicyBundle`], approved with [`ApprovalGrant`]s,
//! reserved as a [`Reservation`] with an [`AuthorityReceipt`], and handed to
//! the signer as an [`AuthorizationEnvelope`]. Enrolled records ([`Asset`],
//! [`ChainWallet`], [`Vault`], [`KeyDescriptor`], [`CounterpartyDestination`])
//! are trusted only through a signed [`MaterialEnrollment`] or an admin
//! quorum. `crates/signer/tests/evm.rs` runs the whole path.

use crate::ids::*;
use crate::primitives::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

// ---------------------------------------------------------------------------
// Institution / vault / wallet / key
// ---------------------------------------------------------------------------

/// Security root of one deployment: everything else names its
/// `institution_id` and `environment_id`.
///
/// How to use it: create one record per environment the institution runs;
/// keys and policies never cross environments (I8).
/// `services/api/tests/http_flow.rs` shows one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Institution {
    /// Institution (security root) this record belongs to.
    pub institution_id: InstitutionId,
    /// Environment (`mainnet`, `testnet`, `dev`...) this record belongs to.
    /// Keys and policies never cross environments (I8).
    pub environment_id: EnvironmentId,
    /// Operator-facing name. Display only; never part of identity.
    pub display_name: String,
}

/// Risk tier of a [`Vault`]. A [`PolicyRule`] can be limited to tiers with
/// `vault_tiers`, so a treasury vault cannot match an operating rule by
/// mistake (see `vault_tier_restricts_rule_matching` in
/// `crates/policy-kernel/src/tests.rs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultTier {
    /// Day-to-day operating funds.
    Operating,
    /// Treasury funds.
    Treasury,
    /// Reserve funds.
    Reserve,
}

/// Logical group of chain wallets that share one risk tier and one policy.
///
/// How to use it: enroll it in the [`MaterialEnrollment`] (by
/// `oic_policy_kernel::vault_hash`); the envelope commits to that hash and the
/// signer refuses a vault record whose hash is not enrolled. Fixtures in
/// `crates/authorization-state/tests/authority.rs` build one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vault {
    /// Vault (risk tier and policy group) this record belongs to.
    pub vault_id: VaultId,
    /// Institution (security root) this record belongs to.
    pub institution_id: InstitutionId,
    /// Environment (`mainnet`, `testnet`, `dev`...) this record belongs to.
    /// Keys and policies never cross environments (I8).
    pub environment_id: EnvironmentId,
    /// Risk tier; policy rules can be restricted to tiers.
    pub tier: VaultTier,
    /// Policy bundle that governs every operation from this vault.
    pub policy_id: PolicyId,
    /// Operator-facing name. Display only; never part of identity.
    pub display_name: String,
}

/// One native address/account bound to one key and one network profile.
///
/// How to use it: enroll it in the [`MaterialEnrollment`] by
/// `oic_policy_kernel::chain_wallet_hash`; the envelope commits to that hash,
/// so the signer refuses a forged wallet record. See
/// `forged_but_consistent_materials_fail_envelope_commitments` in
/// `crates/signer/tests/evm.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainWallet {
    /// Identity of this wallet.
    pub chain_wallet_id: ChainWalletId,
    /// Vault the wallet belongs to.
    pub vault_id: VaultId,
    /// Enrolled chain profile that says how this network's bytes, fees, and
    /// finality are interpreted.
    pub chain_profile_id: ChainProfileId,
    /// Network identity, as committed into evidence and envelopes.
    pub network_id: NetworkId,
    /// Distributed key that controls `address`.
    pub key_id: KeyId,
    /// Epoch of `key_id` the address was derived from.
    pub key_epoch: Epoch,
    /// Chain-native address bytes as the adapter defines them (20 bytes EVM, 32 bytes Solana).
    pub address: Bytes,
    /// Adapter-defined human form, derived from `address`, used only for display.
    pub address_display: String,
    /// Deposits are not active until the ceremony and recovery metadata are committed (§13.1).
    pub active: bool,
}

/// Signed descriptor produced by a distributed key generation ceremony (§7.3).
///
/// How to use it: enroll it in the [`MaterialEnrollment`] by
/// `oic_policy_kernel::key_descriptor_hash`. The envelope commits to both that
/// hash and `public_key_hash`, so changing the threshold, participants, scheme,
/// or networks is refused like changing the key itself. Adapter fixtures in
/// `crates/adapter-evm/tests/common/mod.rs` build one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyDescriptor {
    /// Identity of the key.
    pub key_id: KeyId,
    /// Key epoch; rotation produces a new descriptor with the next epoch.
    pub key_epoch: Epoch,
    /// Signature scheme the key signs with.
    pub scheme: SchemeId,
    /// Group public key the ceremony produced.
    pub public_key: PublicKey,
    /// Signing backend that holds the shares.
    pub backend_id: String,
    /// Source commit of the backend build that ran the ceremony.
    pub backend_commit: String,
    /// Participants holding shares.
    pub participants: Vec<ParticipantId>,
    /// Number of participants needed to sign.
    pub threshold: u16,
    /// Institution (security root) this record belongs to.
    pub institution_id: InstitutionId,
    /// Environment (`mainnet`, `testnet`, `dev`...) this record belongs to.
    /// Keys and policies never cross environments (I8).
    pub environment_id: EnvironmentId,
    /// Networks this key may sign for.
    pub networks: Vec<NetworkId>,
    /// Name of the recovery profile that applies to the key.
    pub recovery_profile: String,
}

impl KeyDescriptor {
    /// The raw public key bytes, without the scheme. The envelope's
    /// `public_key_hash` is computed over the whole canonical [`PublicKey`]
    /// instead (`oic_signer::public_key_hash`); no crate in this workspace
    /// calls this method.
    pub fn public_key_hash_input(&self) -> &[u8] {
        self.public_key.bytes.as_slice()
    }
}

// ---------------------------------------------------------------------------
// Assets and destinations
// ---------------------------------------------------------------------------

/// Asset identity is network + contract/mint. Symbol and decimals are metadata.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetKind {
    /// The network's native coin (ETH, SOL...).
    Native,
    /// ERC-20 token identified by its `contract` address bytes.
    Erc20 { contract: Bytes },
    /// SPL token identified by its `mint` and owning `token_program`.
    SplToken { mint: Bytes, token_program: Bytes },
}

/// Whether an [`Asset`] behaves like a plain transfer. Only `Standard`
/// assets are sent automatically; `Nonstandard` ones are watched only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetBehaviorProfile {
    /// Plain transfer semantics verified against the pinned decoder.
    Standard,
    /// Known fee-on-transfer, rebasing, pausable, upgradeable, or extension-bearing.
    /// Watchable but not automatically sendable.
    Nonstandard,
}

/// Asset registry entry: identity (`network_id` + `asset`) plus display
/// metadata.
///
/// How to use it: enroll it in the [`MaterialEnrollment`] by
/// `oic_policy_kernel::asset_hash`; the signer recomputes that hash, so a
/// forged asset record is refused. Only [`AssetBehaviorProfile::Standard`]
/// assets are sendable. Adapter fixtures in `crates/adapter-evm/tests/common/mod.rs`
/// build them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Asset {
    /// Registry identity of the asset.
    pub asset_id: AssetId,
    /// Network identity, as committed into evidence and envelopes.
    pub network_id: NetworkId,
    /// Chain-native identity (native coin, contract, or mint).
    pub asset: AssetKind,
    /// Decimals for display only; amounts are always base units.
    pub decimals: u8,
    /// Ticker for display only; never identity.
    pub symbol: String,
    /// Whether the asset has plain transfer semantics.
    pub behavior: AssetBehaviorProfile,
}

/// Versioned, verified counterparty destination. Approval binds to a specific
/// version; a later edit is a new version and does not retroactively apply.
///
/// A destination is an administrative-quorum-signed object exactly like a
/// [`PolicyBundle`]: `administrative_signatures` sign
/// `SHA256("OIC/DESTINATION/v1" || CanonicalEncode(all other fields))`.
/// Every verifier that acts on a destination address (signer, independent
/// approval client, authority) checks the quorum, so a coordinator cannot
/// substitute an attacker address under a registered destination id.
///
/// How to use it: sign `oic_policy_kernel::destination_hash(&d)` with the
/// administrative quorum, then enroll that hash in the [`MaterialEnrollment`].
/// `oic_policy_kernel::verify_destination_admin_signatures` refuses it below
/// the quorum. See `destination_activation_and_registration` in
/// `crates/policy-kernel/src/tests.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CounterpartyDestination {
    /// Identity shared by every version of this destination.
    pub destination_id: DestinationId,
    /// Version number; an edit is a new version.
    pub version: u32,
    /// Network the address is on.
    pub network_id: NetworkId,
    /// Chain-native address bytes, as the pinned adapter defines them.
    pub address: Bytes,
    /// Adapter-defined human form of `address`, for display only; compare
    /// `address`, never this string.
    pub address_display: String,
    /// Operator-facing name. Display only.
    pub display_name: String,
    /// Empty means any asset enrolled on `network_id`.
    pub allowed_assets: Vec<AssetId>,
    /// How the address was verified (operator note shown to approvers).
    pub verification_evidence: String,
    /// Epoch from which this version applies.
    pub activation_epoch: Epoch,
    /// Administrative quorum over the destination hash (RFC 0002 §7, §8).
    pub administrative_signatures: Vec<CredentialSignature>,
}

// ---------------------------------------------------------------------------
// Policy
// ---------------------------------------------------------------------------

/// Declared business purpose of an intent. A [`PolicyRule`] matches only the
/// purposes it lists; an empty list matches every purpose.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationPurpose {
    /// Settlement with a counterparty.
    Settlement,
    /// Treasury movement.
    Treasury,
    /// Payroll payment.
    Payroll,
    /// Fee or gas funding.
    Fees,
    /// Move between the institution's own wallets.
    Internal,
    /// Any other purpose.
    Other,
}

/// Role an approval credential holds. A [`PolicyRule`] lists the roles whose
/// grants count toward `required_approvals`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalRole {
    /// Treasury operations approver.
    TreasuryApprover,
    /// Security team approver.
    SecurityApprover,
    /// Administrator.
    Administrator,
    /// Automated service credential.
    Automated,
}

/// Rolling exposure limit over a window, scoped to (vault, asset).
///
/// How to use it: list one or more in `PolicyRule::rolling_limits` (asset
/// outflow) or `PolicyRule::rolling_native_fee_limits` (fees). The kernel
/// counts settled outflow in the window plus outstanding reservations; see
/// `a36_outstanding_counted_after_settled_window_resets` in
/// `crates/policy-kernel/src/tests.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExposureLimit {
    /// Length of the rolling window in seconds.
    pub window_seconds: u64,
    /// Maximum total in the window, in base units.
    pub max_outflow_base_units: Amount,
}

/// One deterministic allow rule. The kernel evaluates rules in order; the
/// first matching rule's requirements apply. Hard denials always dominate.
///
/// How to use it: put rules in [`PolicyBundle::rules`] from most to least
/// specific. An empty `vaults`, `vault_tiers`, `assets`, `destinations`, or
/// `purposes` list matches anything. The first rule whose lists all match
/// applies and its limits are checked afterwards, so a request over a limit
/// is denied rather than matched to a later rule. See
/// `crates/policy-kernel/src/tests.rs` (for example
/// `per_operation_amount_and_fee_limits` and `operating_window_wraps_midnight`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRule {
    /// Rule name; the authority charges limits under it and receipts name it.
    pub rule_id: String,
    /// Vaults this rule may match. Empty matches every vault.
    pub vaults: Vec<VaultId>,
    /// Empty = any enrolled asset.
    pub assets: Vec<AssetId>,
    /// Empty = any registered destination.
    pub destinations: Vec<DestinationId>,
    /// Purposes this rule may match. Empty matches every purpose.
    pub purposes: Vec<OperationPurpose>,
    /// Largest amount one operation may move; above it the kernel denies.
    pub max_amount_per_operation: Amount,
    /// Largest native fee one operation may pay.
    pub max_native_fee_per_operation: Amount,
    /// Rolling outflow limits per (vault, asset) and window.
    pub rolling_limits: Vec<ExposureLimit>,
    /// Number of distinct valid approval grants needed.
    pub required_approvals: u8,
    /// Roles whose grants count toward `required_approvals`.
    pub approval_roles: Vec<ApprovalRole>,
    /// Proposer may never also count as an approver when true.
    pub exclude_proposer: bool,
    /// Operating window as seconds-of-day UTC; `None` = always.
    pub operating_window: Option<(u32, u32)>,
    /// Vault risk tiers this rule may match (RFC 0001 §3.1, §4.1).
    ///
    /// How to use: list the tiers a rule is for, such as
    /// `vec![VaultTier::Operating]` for a low-approval operating rule, so a
    /// treasury or reserve vault listed in `vaults` by mistake still cannot
    /// match it. Empty matches every tier. The policy kernel's `match_rule`
    /// skips a rule whose list omits the vault's tier, so the next rule in
    /// bundle order applies or the operation is denied with
    /// `NO_MATCHING_RULE`. Left empty, the field is omitted from the
    /// canonical encoding, so existing policy hashes do not change.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vault_tiers: Vec<VaultTier>,
    /// Rolling budgets on native-unit network fees, per (vault, fee network)
    /// and window (RFC 0001 §4.1, §5.3).
    ///
    /// How to use: add `ExposureLimit { window_seconds: 86_400,
    /// max_outflow_base_units }` to cap the fees one vault may spend on a
    /// network per day, counting settled fees in the window plus the maximum
    /// fee of every outstanding reservation. The kernel denies with
    /// `ROLLING_NATIVE_FEE_LIMIT_EXCEEDED` when this operation's maximum fee
    /// would cross a limit, and the authority enforces the same limits
    /// atomically when it reserves. Left empty, the field is omitted from
    /// the canonical encoding, so existing policy hashes do not change.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rolling_native_fee_limits: Vec<ExposureLimit>,
    /// Device-bound authenticator allowlist (RFC 0003 §15.6). Empty means no
    /// requirement. When nonempty, the authority records an approval for an
    /// intent this rule matches only from a WebAuthn credential whose
    /// admin-enrolled `aaguid` is listed; Ed25519 approval keys and passkeys
    /// enrolled without an AAGUID (synced, unattested) are refused with
    /// `PolicyDenied`. Each entry is a 16-byte AAGUID. Omitted from the
    /// canonical encoding when empty, so existing policy hashes do not change.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_authenticator_aaguids: Vec<Bytes>,
    /// More approvals for larger amounts, on top of `required_approvals`.
    ///
    /// How to use: add `ApprovalTier { above_base_units: Amount(1_000), required_approvals: 2 }`
    /// so an operation moving more than 1,000 base units of the rule's asset
    /// needs two distinct approvers while smaller ones need `required_approvals`.
    /// Amounts are base units of whatever asset the rule matches, so the same
    /// rule shape works on every chain. [`PolicyRule::required_approvals_for`]
    /// gives the count for an amount; the policy kernel and the authority both
    /// use it. Omitted from the canonical encoding when empty, so existing
    /// policy hashes do not change.
    ///
    /// Verify: `cargo test -p oic-policy-kernel approval_tiers_raise_quorum_above_each_threshold` and
    /// `cargo test -p oic-authorization-state --test approvals token_transfer_over_limit_needs_extra_approvers`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approval_tiers: Vec<ApprovalTier>,
    /// An automated co-signer that must approve every operation this rule
    /// matches, in addition to the human quorum (like an API co-signer).
    ///
    /// How to use: enroll an Ed25519 approval credential with role
    /// `Automated` through the admin quorum (`Authority::change_credential`),
    /// name its credential id here, and give the API its callback URL
    /// (`OIC_COSIGNER_<ID>_URL`). The API calls the callback at submit; the
    /// callback answers approve with a grant signed by that key, or a signed
    /// reject. The policy kernel returns `RequireApprovals` with
    /// `COSIGNER_APPROVAL_MISSING` until a valid grant from this credential is
    /// present, so the D1 authority and every signer refuse without it. The
    /// co-signer's grant never counts toward `required_approvals`. Omitted
    /// from the canonical encoding when `None`, so existing policy hashes do
    /// not change; removing it is a widening change.
    ///
    /// Verify: `cargo test -p oic-policy-kernel cosigner_` and
    /// `cargo test -p oic-signer --test cosigner missing_cosigner_signature_refuses`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cosigner: Option<CredentialId>,
}

/// An amount threshold in a [`PolicyRule`]: an operation whose amount is
/// strictly greater than `above_base_units` needs at least `required_approvals`.
///
/// How to use: list one per threshold in `PolicyRule::approval_tiers`; the
/// largest count among the tiers an amount exceeds applies, and never fewer
/// than the rule's own `required_approvals`.
///
/// Verify: `cargo test -p oic-policy-kernel approval_tiers_raise_quorum_above_each_threshold`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalTier {
    /// Amounts strictly above this many base units use this tier.
    pub above_base_units: Amount,
    /// Distinct approvals an amount in this tier needs.
    pub required_approvals: u8,
}

impl PolicyRule {
    /// How many distinct approvals an operation moving `amount` base units
    /// needs under this rule: the largest of `required_approvals` and every
    /// tier whose `above_base_units` the amount exceeds.
    ///
    /// How to use: pass the operation's largest asset outflow. The policy
    /// kernel and the authority's reserve check call it, so callers that only
    /// explain a requirement (builders, approval displays) should too.
    ///
    /// Verify: `cargo test -p oic-policy-kernel approval_tiers_raise_quorum_above_each_threshold`.
    pub fn required_approvals_for(&self, amount: Amount) -> u8 {
        self.approval_tiers
            .iter()
            .filter(|tier| amount > tier.above_base_units)
            .map(|tier| tier.required_approvals)
            .fold(self.required_approvals, u8::max)
    }
}

/// Signed, versioned policy: ordered allow rules plus hard denials.
///
/// How to use it: build the bundle, sign
/// `oic_policy_kernel::policy_hash(&bundle)` with an administrative quorum, and
/// activate it at the authority. The kernel checks the quorum with
/// `oic_policy_kernel::verify_policy_admin_signatures`, evaluates hard denials
/// first, then the first matching [`PolicyRule`]; no match is denied with
/// `NO_MATCHING_RULE`. `crates/policy-kernel/src/tests.rs` covers evaluation and
/// `policy_hash_excludes_signatures_and_binds_rules` the hash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyBundle {
    /// Identity of this policy.
    pub policy_id: PolicyId,
    /// Epoch of this version; a new version takes the next epoch.
    pub policy_epoch: Epoch,
    /// Institution (security root) this record belongs to.
    pub institution_id: InstitutionId,
    /// Environment (`mainnet`, `testnet`, `dev`...) this record belongs to.
    /// Keys and policies never cross environments (I8).
    pub environment_id: EnvironmentId,
    /// Allow rules in evaluation order; the first match applies.
    pub rules: Vec<PolicyRule>,
    /// Hard denials evaluated first.
    pub denied_destinations: Vec<DestinationId>,
    /// Hard-denied assets, evaluated before any rule.
    pub denied_assets: Vec<AssetId>,
    /// Oldest evidence the kernel accepts (capped by the evidence's own
    /// `max_staleness_seconds`); older evidence is denied with `EvidenceStale`.
    pub max_evidence_age_seconds: u64,
    /// Version of the destination allowlist; committed in the envelope.
    pub allowlist_version: u32,
    /// Epoch from which this bundle applies.
    pub activation_epoch: Epoch,
    /// Delay before a widening configuration change takes effect (RFC 0001 §4.2).
    ///
    /// How to use: set it (for example `86_400`) on the active bundle; from
    /// then on the authority holds every widening policy for this many seconds
    /// (`Authority::propose_policy`, then `Authority::activate_scheduled_policy`
    /// once due), and the API holds new beneficiaries the same way. Narrowing
    /// changes still activate at once, so an emergency restriction is never
    /// delayed. Lowering the delay is itself widening. Zero (the default) is
    /// omitted from the canonical encoding, so existing policy hashes do not
    /// change.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub privilege_expansion_delay_seconds: u64,
    /// Pre-sign transaction screening, one entry per screened vault.
    ///
    /// How to use: add `VaultScreening { vault_id, denied_addresses,
    /// providers }` for each vault whose destinations must be screened. The
    /// policy kernel denies a destination on `denied_addresses` with
    /// `SCREENING_DENIED_ADDRESS` on every chain, and the D1 authority refuses
    /// to record approvals or reserve for an intent in a screened vault until
    /// a passing screening verdict is recorded (`Authority::record_check`).
    /// Removing a vault, a denied address or a provider is a widening change.
    /// Empty (the default) is omitted from the canonical encoding, so
    /// existing policy hashes do not change.
    ///
    /// Verify: `cargo test -p oic-authorization-state --test checks screening_deny_refuses`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub screening: Vec<VaultScreening>,
    /// Administrative-quorum signatures over the record's domain-separated
    /// hash (see the type doc). Verifiers count only signatures by enrolled
    /// admin credentials and refuse the record below the quorum.
    pub administrative_signatures: Vec<CredentialSignature>,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// Screening configuration for one vault, carried in
/// [`PolicyBundle::screening`] and signed with the rest of the policy.
///
/// How to use: list chain-native addresses to refuse in `denied_addresses`
/// (compared as bytes on their network, so the same entry shape works for
/// Bitcoin, EVM, Solana and every other adapter) and the names of HTTP
/// screening providers in `providers`. A provider's URL and bearer token come
/// from the API's environment (`OIC_SCREENING_<NAME>_URL`,
/// `OIC_SCREENING_<NAME>_TOKEN`), never from the policy or the repository.
/// An entry with no providers screens against the deny-list only.
///
/// Verify: `cargo test -p oic-policy-kernel screening_denied_address_denies_on_every_chain`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultScreening {
    /// The screened vault.
    pub vault_id: VaultId,
    /// Destinations refused before any provider is asked.
    pub denied_addresses: Vec<ScreenedAddress>,
    /// Provider names (`[a-z0-9-]`, 1 to 32 bytes) whose verdicts must all
    /// allow the destination.
    pub providers: Vec<String>,
}

/// One chain-native address on one network, as a deny-list entry.
///
/// How to use: copy `network_id` and `address` from the destination record
/// (`CounterpartyDestination::address`), not from its display string.
///
/// Verify: `cargo test -p oic-policy-kernel screening_denied_address_denies_on_every_chain`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScreenedAddress {
    /// Network the address is on.
    pub network_id: NetworkId,
    /// Chain-native address bytes.
    pub address: Bytes,
}

impl PolicyBundle {
    /// The screening entry for `vault_id`, or `None` when the vault is not
    /// screened.
    ///
    /// How to use: the API asks the providers named here before it records a
    /// verdict; the kernel and the D1 authority use it to refuse.
    ///
    /// Verify: `cargo test -p oic-authorization-state --test checks`.
    pub fn screening_for(&self, vault_id: &VaultId) -> Option<&VaultScreening> {
        self.screening.iter().find(|s| &s.vault_id == vault_id)
    }
}

/// Signature by an enrolled credential over a domain-separated hash.
///
/// How to use it: add one per administrator to `administrative_signatures`.
/// Verifiers count only distinct enrolled credentials whose signature
/// verifies (`oic_policy_kernel::count_quorum_signatures`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialSignature {
    /// Enrolled credential that signed.
    pub credential_id: CredentialId,
    /// Signature over the record's domain-separated hash.
    pub signature: SignatureBytes,
}

/// The asset, chain wallet, vault, key descriptor, and counterparty
/// destination records an institution enrolled, pinned by their envelope
/// commitment hashes. Like
/// [`PolicyBundle`], `administrative_signatures` sign
/// `SHA256("OIC/MATERIAL_ENROLLMENT/v1" || CanonicalEncode(all other fields))`,
/// so the set a signer accepts is anchored to the same administrative keys
/// that already sign destinations and policy bundles. It does not protect
/// against an attacker who can also replace those admin keys in the signer's
/// trust roots. A newer enrollment replaces the whole set: dropping a hash
/// revokes that record.
///
/// How to use it: fill the hash sets, sign with
/// `oic_policy_kernel::sign_material_enrollment`, and give it to signers. They
/// refuse it below the admin quorum and refuse an older `enrollment_epoch`
/// once they have seen a newer one. See
/// `material_enrollment_requires_admin_quorum_and_names_the_key` and
/// `older_material_enrollment_epoch_is_refused_after_a_newer_one` in
/// `crates/signer/tests/evm.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaterialEnrollment {
    /// Institution (security root) this record belongs to.
    pub institution_id: InstitutionId,
    /// Environment (`mainnet`, `testnet`, `dev`...) this record belongs to.
    /// Keys and policies never cross environments (I8).
    pub environment_id: EnvironmentId,
    /// Epoch of this enrollment; a newer one replaces the whole set.
    pub enrollment_epoch: Epoch,
    /// `asset_hash` of each enrolled asset.
    pub assets: BTreeSet<Hash32>,
    /// `chain_wallet_hash` of each enrolled chain wallet.
    pub wallets: BTreeSet<Hash32>,
    /// `vault_hash` of each enrolled vault.
    pub vaults: BTreeSet<Hash32>,
    /// `key_descriptor_hash` of each enrolled key descriptor.
    pub keys: BTreeSet<Hash32>,
    /// `destination_hash` of each currently enrolled destination version.
    /// Leaving out an older version supersedes it.
    pub destinations: BTreeSet<Hash32>,
    /// Administrative-quorum signatures over the record's domain-separated
    /// hash (see the type doc). Verifiers count only signatures by enrolled
    /// admin credentials and refuse the record below the quorum.
    pub administrative_signatures: Vec<CredentialSignature>,
}

// ---------------------------------------------------------------------------
// Intent
// ---------------------------------------------------------------------------

/// How approval binds to the transaction: to one exact candidate, or to a
/// bounded template the builder may fill after approval.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalMode {
    /// Approve one exact candidate; any rebuild needs new approval.
    ExactCandidate,
    /// Approve a [`BoundedTransferTemplate`]; only its fillable fields may change.
    BoundedDirectTransfer,
}

/// What an [`Intent`] asks to do. V0 supports only asset transfers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentOperation {
    /// Send `amount_base_units` of `asset_id` to one destination version.
    AssetTransfer {
        /// Registry asset this record moves or counts.
        asset_id: AssetId,
        /// Amount in the asset's base units (no decimals applied).
        amount_base_units: Amount,
        /// Registered counterparty destination.
        destination_id: DestinationId,
        /// Version of `destination_id`. Approval binds to this exact version; a
        /// later edit is a new version and does not apply retroactively.
        destination_version: u32,
    },
}

/// Caller-set limits an intent's candidates must stay within.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntentConstraints {
    /// Largest native fee any candidate may pay.
    pub max_network_fee_base_units: Amount,
    /// How approval binds to the transaction.
    pub approval_mode: ApprovalMode,
    /// How many times the payment may succeed on chain.
    pub maximum_successful_payments: u8,
}

/// Immutable business intent (§13.2). The idempotency key scope is
/// (institution, route, canonical body). Unknown fields are rejected on
/// deserialization so client mistakes (typos, stale clients) surface as an
/// error instead of being silently dropped before signing.
///
/// How to use it: build one per business request, hash it with
/// `oic_policy_kernel::intent_hash`, and submit it; every later object binds to
/// that hash. `services/api/tests/http_flow.rs` shows the API refusing an
/// unknown field and naming it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    /// Intent schema version; `services/api` accepts only `1`.
    pub schema_version: u16,
    /// Identity of this intent.
    pub intent_id: IntentId,
    /// Institution (security root) this record belongs to.
    pub institution_id: InstitutionId,
    /// Environment (`mainnet`, `testnet`, `dev`...) this record belongs to.
    /// Keys and policies never cross environments (I8).
    pub environment_id: EnvironmentId,
    /// Vault the funds leave from.
    pub vault_id: VaultId,
    /// Wallet the funds leave from.
    pub chain_wallet_id: ChainWalletId,
    /// Enrolled chain profile that says how this network's bytes, fees, and
    /// finality are interpreted.
    pub chain_profile_id: ChainProfileId,
    /// What to do.
    pub operation: IntentOperation,
    /// Fee and approval limits.
    pub constraints: IntentConstraints,
    /// Declared purpose; policy rules match on it.
    pub purpose: OperationPurpose,
    /// Caller's own reference (invoice, ticket). Display only.
    pub external_reference: String,
    /// Credential that proposed it; rules with `exclude_proposer` do not
    /// count its approval.
    pub proposer_credential_id: CredentialId,
    /// When the intent was created.
    pub created_at: UnixSeconds,
}

// ---------------------------------------------------------------------------
// Approval grants
// ---------------------------------------------------------------------------

/// Fields a bounded template permits the builder to fill after approval.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FillableField {
    /// Solana recent blockhash.
    SolanaRecentBlockhash,
    /// EVM nonce.
    EvmNonce,
    /// EVM fee fields (max fee, priority fee).
    EvmFeeFields,
    /// EVM gas limit.
    EvmGasLimit,
}

/// Bounded-intent template (§3.4). V0 supports direct transfers only.
///
/// How to use it: put it in [`GrantScope::BoundedDirectTransfer`]. Adapters
/// accept a filled candidate only when everything except the `fillable`
/// fields matches the template; see `template_fillable_fields_enforced` in
/// `crates/adapter-evm/tests/adapter.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundedTransferTemplate {
    /// Wallet the funds leave from.
    pub chain_wallet_id: ChainWalletId,
    /// Network of the transfer.
    pub network_id: NetworkId,
    /// Registry asset this record moves or counts.
    pub asset_id: AssetId,
    /// Amount in the asset's base units (no decimals applied).
    pub amount_base_units: Amount,
    /// Registered counterparty destination.
    pub destination_id: DestinationId,
    /// Version of `destination_id`. Approval binds to this exact version; a
    /// later edit is a new version and does not apply retroactively.
    pub destination_version: u32,
    /// Exact recipient address bytes.
    pub destination_address: Bytes,
    /// Largest native fee the filled transaction may pay.
    pub max_native_fee_base_units: Amount,
    /// How many times the payment may succeed on chain.
    pub maximum_successful_payments: u8,
    /// Fields the builder may fill after approval; nothing else may differ.
    pub fillable: Vec<FillableField>,
}

/// What an [`ApprovalGrant`] approves: one exact candidate, or a bounded
/// template.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantScope {
    /// Approve one exact candidate. `preview_hash` is
    /// `oic_policy_kernel::preview_hash` over the candidate, its decoded operation,
    /// and its evidence, so approval covers what the approver was shown.
    ExactCandidate {
        /// Approved candidate.
        candidate_id: CandidateId,
        /// Approved candidate revision.
        candidate_revision: u32,
        /// `SHA256("OIC/PREVIEW/v1" || ...)` of what the approver was shown.
        preview_hash: Hash32,
    },
    /// Approve any direct transfer that matches `template`.
    BoundedDirectTransfer {
        /// Bounds the filled transaction must stay within.
        template: BoundedTransferTemplate,
    },
}

/// Unsigned body of an approval grant; `ApprovalGrant.signature` covers
/// `SHA256("OIC/APPROVAL/v1" || CanonicalEncode(body))`.
///
/// How to use it: fill it for the intent and candidate you were shown, sign
/// `oic_policy_kernel::grant_signing_hash(&body)`, and wrap the result in an
/// [`ApprovalGrant`]. The kernel refuses a grant whose `approver_role` differs
/// from the enrolled credential's role with `ScopeMismatch`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalGrantBody {
    /// Identity of this grant.
    pub grant_id: GrantId,
    /// Institution (security root) this record belongs to.
    pub institution_id: InstitutionId,
    /// Environment (`mainnet`, `testnet`, `dev`...) this record belongs to.
    /// Keys and policies never cross environments (I8).
    pub environment_id: EnvironmentId,
    /// Vault (risk tier and policy group) this record belongs to.
    pub vault_id: VaultId,
    /// Intent this record serves.
    pub intent_id: IntentId,
    /// `SHA256("OIC/INTENT/v1" || CanonicalEncode(intent))`, computed with
    /// `oic_policy_kernel::intent_hash`.
    pub intent_hash: Hash32,
    /// Policy bundle that governs this record.
    pub policy_id: PolicyId,
    /// Epoch of the policy bundle in force when this record was made.
    pub policy_epoch: Epoch,
    /// What is approved.
    pub scope: GrantScope,
    /// Credential that signs the grant.
    pub approver_credential_id: CredentialId,
    /// Role the approver claims; must match the enrolled credential.
    pub approver_role: ApprovalRole,
    /// When the issuer signed it.
    pub issued_at: UnixSeconds,
    /// After this time the grant no longer counts.
    pub expires_at: UnixSeconds,
}

/// A signed approval: [`ApprovalGrantBody`] plus the approver's signature
/// over `oic_policy_kernel::grant_signing_hash(&body)`.
///
/// How to use it: sign with an Ed25519 approval key or a WebAuthn ES256
/// credential (`oic_webauthn`), then submit it to the authority.
/// `crates/policy-kernel/src/approvals.rs` refuses an unenrolled credential
/// or a bad signature with `InvalidSignature`, a role that differs from the
/// enrolled one with `ScopeMismatch`, an expired grant with `PolicyDenied`,
/// and a grant issued in the future with `StaleEvidence`. See
/// `crates/authorization-state/tests/approvals.rs` and
/// `crates/approval-verifier/tests/display.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalGrant {
    /// The signed grant body.
    pub body: ApprovalGrantBody,
    /// Approver's signature (`Ed25519Pure` or `WebAuthnEs256`).
    pub signature: SignatureBytes,
}

// ---------------------------------------------------------------------------
// Candidates, decoded operations, resources
// ---------------------------------------------------------------------------

/// One payload the backend must sign for a candidate. The signer derives
/// these itself from the native bytes and refuses a candidate whose claimed
/// payloads differ with `UnverifiableTransaction`.
///
/// See `VerifiedOperation::signing_payloads` for the derived copy the signer
/// compares with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeSigningPayload {
    /// Position of this payload within the candidate.
    pub payload_index: u16,
    /// Scheme the payload must be signed with.
    pub scheme_id: SchemeId,
    /// For prehashed schemes: the 32-byte digest. For pure schemes: the full message.
    pub message_or_digest: Bytes,
    /// Key that must sign it.
    pub required_key_id: KeyId,
    /// Adapter-defined context (e.g. `"evm-type2"`, `"solana-message-v0"`).
    pub native_signing_context: String,
}

/// Exact unsigned native transaction and the payloads the signer must derive.
///
/// How to use it: a builder produces it with a pinned adapter's
/// `build_candidate`. Verifiers never trust its payloads or claims:
/// they decode `native_unsigned_bytes` themselves into a
/// [`VerifiedOperation`]. Adapter fixtures in
/// `crates/adapter-evm/tests/common/mod.rs` build them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Candidate {
    /// Identity of this candidate.
    pub candidate_id: CandidateId,
    /// Revision; a rebuild gets a new revision.
    pub candidate_revision: u32,
    /// Intent this record serves.
    pub intent_id: IntentId,
    /// Operation family: the original candidate and every replacement built
    /// for the same intent.
    pub operation_family_id: OperationFamilyId,
    /// Enrolled chain profile that says how this network's bytes, fees, and
    /// finality are interpreted.
    pub chain_profile_id: ChainProfileId,
    /// Adapter that built it.
    pub adapter_id: AdapterId,
    /// Version of `adapter_id` that built or decoded it.
    pub adapter_version: String,
    /// Exact unsigned native transaction bytes. Verifiers decode these,
    /// never any summary.
    pub native_unsigned_bytes: Bytes,
    /// Payloads the builder claims; the signer re-derives and compares them.
    pub signing_payloads: Vec<NativeSigningPayload>,
    /// `SHA256("OIC/EVIDENCE/v1" || CanonicalEncode(evidence))`, computed with
    /// `oic_adapter_api::evidence_hash`.
    pub evidence_bundle_hash: Hash32,
    /// When the builder built it.
    pub built_at: UnixSeconds,
}

/// Chain-native resource that must be reserved before signing (§5.3, §9.2, §10.5).
///
/// How to use it: adapters list every resource a candidate consumes in
/// [`ResourceClaims::resources`]; the authority refuses a second reservation
/// of the same resource with `ResourceConflict`. Each adapter's
/// `tests/adapter.rs` asserts the resources it derives.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeResource {
    /// EVM account nonce of `sender`.
    EvmNonce { network_id: NetworkId, sender: Bytes, nonce: u64 },
    /// Solana recent blockhash used by `fee_payer`.
    SolanaBlockhash { network_id: NetworkId, fee_payer: Bytes, blockhash: Bytes },
    /// Solana durable nonce account and its current value.
    SolanaDurableNonce { network_id: NetworkId, nonce_account: Bytes, nonce_value: Bytes },
    /// Bitcoin UTXO `txid:vout`.
    BitcoinUtxo { network_id: NetworkId, txid: Bytes, vout: u32 },
    /// Sui owned object at `version`.
    SuiObject { network_id: NetworkId, object_id: Bytes, version: u64 },
    /// Aptos account sequence number of `sender`.
    AptosSequence { network_id: NetworkId, sender: Bytes, sequence: u64 },
    /// Cosmos SDK account sequence of `account`.
    CosmosSequence { network_id: NetworkId, account: Bytes, sequence: u64 },
    /// XRPL account sequence of `account`.
    XrplSequence { network_id: NetworkId, account: Bytes, sequence: u32 },
}

/// Worst-case outflow for one asset, charged to the budget.
///
/// List one per asset in [`ResourceClaims::asset_outflows`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct AssetOutflow {
    /// Asset that leaves.
    pub asset_id: AssetId,
    /// Largest amount that can leave, in base units.
    pub amount_base_units: Amount,
}

/// Worst-case native fee in native units. Reserved separately from asset outflow.
///
/// List one per fee network in [`ResourceClaims::native_fees`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct NativeFee {
    /// Network whose native coin pays the fee.
    pub network_id: NetworkId,
    /// Largest fee, in native base units.
    pub amount_base_units: Amount,
}

/// Everything a candidate consumes: native resources plus worst-case
/// outflows and fees.
///
/// How to use it: the adapter derives claims from the native bytes; the
/// authority reserves them atomically, refusing with `ResourceConflict` when a
/// resource is already held and `BudgetExceeded` when a limit would be crossed.
/// Receipts commit to `SHA256("OIC/RESOURCE_CLAIMS/v1" || CanonicalEncode(claims))`
/// (`oic_authorization_state::claims_hash`). See
/// `crates/authorization-state/tests/authority.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceClaims {
    /// Native resources that must be reserved exclusively.
    pub resources: Vec<NativeResource>,
    /// Worst-case asset outflows charged to budgets.
    pub asset_outflows: Vec<AssetOutflow>,
    /// Worst-case native fees charged to fee budgets.
    pub native_fees: Vec<NativeFee>,
}

/// Chain-neutral meaning of a decoded candidate. An adapter MUST produce one of
/// these variants or fail with `UnsupportedCapability`; it must never
/// summarise an unrecognised transaction as a transfer.
///
/// How to use it: read it from [`VerifiedOperation::decoded`] or use the
/// accessors below; never build one from a candidate's own description.
/// `crates/adapter-evm/tests/adapter.rs` asserts the decoded transfer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecodedOperation {
    /// A single transfer of `amount_base_units` of `asset` from `sender` to
    /// `recipient`.
    DirectTransfer {
        /// Network of the transfer.
        network_id: NetworkId,
        /// Chain-native asset identity as decoded.
        asset: AssetKind,
        /// Sender address bytes.
        sender: Bytes,
        /// Recipient address bytes.
        recipient: Bytes,
        /// Amount of `asset` moved, in base units.
        amount_base_units: Amount,
        /// Native value moved in addition to token amount (must be zero for ERC-20 transfers).
        native_value_base_units: Amount,
        /// Largest native fee the transaction can pay.
        max_native_fee_base_units: Amount,
        /// Adapter-specific verified detail, canonically encoded (e.g. decoded instruction list).
        native_detail: Bytes,
    },
    /// A fee-only transaction that consumes the native resource of an
    /// intent's earlier candidates and moves nothing (RFC 0001 §9.4, §12.2):
    /// on EVM a zero-value, empty-calldata transaction from `sender` to
    /// itself at the stuck nonce. Once it executes, no earlier candidate of
    /// the operation family can. It is authorized only through the
    /// cancellation target (`oic_adapter_api::AuthorizationTarget::Cancellation`),
    /// never as a transfer.
    Cancellation {
        /// Network of the transaction.
        network_id: NetworkId,
        /// Sender address bytes; also the only account the transaction touches.
        sender: Bytes,
        /// Largest native fee the transaction can pay.
        max_native_fee_base_units: Amount,
        /// Adapter-specific verified detail, canonically encoded (EVM: the
        /// nonce it consumes, fee fields, gas limit, signing digest).
        native_detail: Bytes,
    },
}

/// The asset a cancellation pays its fee in, for [`DecodedOperation::asset`].
static NATIVE_ASSET: AssetKind = AssetKind::Native;

impl DecodedOperation {
    /// Recipient address bytes. A cancellation sends to its own sender.
    pub fn recipient(&self) -> &Bytes {
        match self {
            DecodedOperation::DirectTransfer { recipient, .. } => recipient,
            DecodedOperation::Cancellation { sender, .. } => sender,
        }
    }
    /// Sender address bytes.
    pub fn sender(&self) -> &Bytes {
        match self {
            DecodedOperation::DirectTransfer { sender, .. } | DecodedOperation::Cancellation { sender, .. } => sender,
        }
    }
    /// Amount moved, in the asset's base units. Zero for a cancellation.
    pub fn amount(&self) -> Amount {
        match self {
            DecodedOperation::DirectTransfer { amount_base_units, .. } => *amount_base_units,
            DecodedOperation::Cancellation { .. } => Amount::ZERO,
        }
    }
    /// Chain-native asset identity. A cancellation moves no asset and pays
    /// its fee in the native coin, so it reports [`AssetKind::Native`].
    pub fn asset(&self) -> &AssetKind {
        match self {
            DecodedOperation::DirectTransfer { asset, .. } => asset,
            DecodedOperation::Cancellation { .. } => &NATIVE_ASSET,
        }
    }
    /// Network of the operation.
    pub fn network_id(&self) -> &NetworkId {
        match self {
            DecodedOperation::DirectTransfer { network_id, .. } | DecodedOperation::Cancellation { network_id, .. } => network_id,
        }
    }
    /// Largest native fee the transaction can pay.
    pub fn max_native_fee(&self) -> Amount {
        match self {
            DecodedOperation::DirectTransfer { max_native_fee_base_units, .. }
            | DecodedOperation::Cancellation { max_native_fee_base_units, .. } => *max_native_fee_base_units,
        }
    }
    /// Whether this is a fee-only cancellation rather than a transfer.
    pub fn is_cancellation(&self) -> bool {
        matches!(self, DecodedOperation::Cancellation { .. })
    }
}

/// Output of signer-local verification: the decoded operation bound to the
/// exact bytes, the derived payloads, and the resource claims.
///
/// How to use it: call the pinned adapter's `verify_candidate` (the
/// `ChainAdapter` trait in `oic_adapter_api`) on a [`Candidate`]; it returns
/// this or fails with `UnsupportedCapability` or `UnverifiableTransaction`.
/// Feed `decoded` and `claims` to the policy kernel and the authority. Each
/// adapter's `tests/adapter.rs` shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedOperation {
    /// Chain-neutral meaning of the bytes.
    pub decoded: DecodedOperation,
    /// `SHA256("OIC/DECODED_OPERATION/v1" || CanonicalEncode(decoded))`, computed
    /// with `oic_adapter_api::decoded_operation_hash`.
    pub decoded_operation_hash: Hash32,
    /// Payloads derived from the bytes by the verifier.
    pub signing_payloads: Vec<NativeSigningPayload>,
    /// Resources, outflows, and fees derived from the bytes.
    pub claims: ResourceClaims,
    /// Adapter that verified it.
    pub adapter_id: AdapterId,
    /// Version of `adapter_id` that built or decoded it.
    pub adapter_version: String,
    /// Hash of the verifier build that decoded the candidate.
    pub verifier_build_hash: Hash32,
}

// ---------------------------------------------------------------------------
// Evidence
// ---------------------------------------------------------------------------

/// How far the evidence can be trusted. Policy decides which levels it
/// accepts.
///
/// A bundle declares its level, but the declaration counts only as far as
/// the bundle's [`EvidenceAttestation`]s from sources the chain profile
/// enrolls support it; `oic_adapter_api::check_evidence_scope` refuses any
/// other declaration (RFC 0001 §12.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceTrustLevel {
    /// Operator-run validating node.
    ValidatingNode,
    /// Explicitly trusted provider with cross-check.
    TrustedProviderCrossChecked,
    /// Single provider, no cross-check. Usable only where policy permits.
    SingleProvider,
    /// In-process simulator for development and conformance tests only.
    DevelopmentSimulator,
}

/// A point in chain history: height, hash, and the commitment level it was
/// read at.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateReference {
    /// Block number / slot / ledger index.
    pub height: u64,
    /// Block hash / bank hash / ledger hash.
    pub hash: Bytes,
    /// Chain-profile-defined commitment ("finalized", "safe", "confirmed", ...).
    pub commitment: String,
}

/// State references, source identities, decoded dependencies, and freshness.
/// `items` carries chain-specific decoded dependencies keyed by adapter-defined
/// names (e.g. `"alt:<address>"`, `"account:<address>"`, `"code:<address>"`).
///
/// How to use it: the builder reads it from chain sources, and the envelope
/// commits to `oic_adapter_api::evidence_hash`. The kernel denies evidence
/// older than the smaller of the policy's `max_evidence_age_seconds` and
/// `max_staleness_seconds`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceBundle {
    /// Chain profile the evidence was read under.
    pub chain_profile_id: ChainProfileId,
    /// Network the evidence is from.
    pub network_id: NetworkId,
    /// Chain state the evidence was read at.
    pub state: StateReference,
    /// Sources that supplied the evidence.
    pub sources: Vec<EvidenceSourceId>,
    /// Trust level of the sources.
    pub trust_level: EvidenceTrustLevel,
    /// When the evidence was read.
    pub observed_at: UnixSeconds,
    /// Oldest the evidence may be when used.
    pub max_staleness_seconds: u64,
    /// Version of the verifier that read it.
    pub verifier_version: String,
    /// Chain-specific decoded dependencies, keyed by adapter-defined names.
    pub items: BTreeMap<String, Bytes>,
    /// Signatures of enrolled evidence sources over this bundle's content.
    /// Every level except `DevelopmentSimulator` needs attestations that
    /// support it (`oic_adapter_api::check_evidence_scope`). Omitted from the
    /// encoding when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attestations: Vec<EvidenceAttestation>,
}

/// What an enrolled evidence source is, as the profile's enrollment states
/// it. The bundle producer cannot change it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceSourceKind {
    /// A validating node the institution operates.
    ValidatingNode,
    /// An explicitly trusted provider (an RPC company or another operator).
    Provider,
}

/// One evidence source a chain profile trusts, with the key its
/// attestations must verify under (RFC 0001 §12.3 "explicitly trusted
/// evidence infrastructure").
///
/// How to use it: enroll it in `ChainProfile::evidence_sources`; the
/// profile hash, and so every envelope built under the profile, commits to
/// it. Two sources with the same `failure_domain` count as one for
/// cross-checking ("two endpoints from one provider may share one failure
/// domain").
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrolledEvidenceSource {
    /// Identity recorded in `EvidenceBundle::sources` and attestations.
    pub source_id: EvidenceSourceId,
    /// Operator or provider whose failure affects this source.
    pub failure_domain: String,
    /// What the source is.
    pub kind: EvidenceSourceKind,
    /// Ed25519 (`Ed25519Pure`) key the source signs attestations with.
    pub public_key: PublicKey,
}

/// An evidence source's signature over a bundle's content, taken at
/// `observed_at`. The signed message is
/// `oic_adapter_api::evidence_attestation_hash(bundle, source_id, observed_at)`,
/// which covers the profile id, network, state, verifier version and every
/// item, but not the declared trust level, sources list, or other
/// attestations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceAttestation {
    /// The enrolled source that signed.
    pub source_id: EvidenceSourceId,
    /// When this source read the evidence.
    pub observed_at: UnixSeconds,
    /// Signature over the attestation hash.
    pub signature: SignatureBytes,
}

/// Validated freshness context handed to the policy kernel. It is produced by
/// the authority or signer from a trusted clock source, never by the caller.
///
/// How to use it: pass `FreshnessContext { now }` from a trusted clock to the
/// authority and policy calls; tests in
/// `crates/authorization-state/tests/authority.rs` set it explicitly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreshnessContext {
    /// Trusted current time.
    pub now: UnixSeconds,
}

// ---------------------------------------------------------------------------
// Reservation, authority receipt, issuance
// ---------------------------------------------------------------------------

/// Authority-held reservation of a candidate's [`ResourceClaims`] until it is
/// issued or released.
///
/// How to use it: the authority creates and owns it when it reserves; callers
/// read it and never build it. See `crates/authorization-state/src/authority.rs`
/// and `services/coordinator/tests/coordinator.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reservation {
    /// Identity of this reservation.
    pub reservation_id: ReservationId,
    /// Version of this reservation; receipts bind to it.
    pub reservation_version: u32,
    /// Operation family: the original candidate and every replacement built
    /// for the same intent.
    pub operation_family_id: OperationFamilyId,
    /// Candidate (one exact unsigned native transaction) this record refers to.
    pub candidate_id: CandidateId,
    /// Revision of `candidate_id`; the pair names one exact candidate.
    pub candidate_revision: u32,
    /// Vault (risk tier and policy group) this record belongs to.
    pub vault_id: VaultId,
    /// Reserved resources, outflows, and fees.
    pub claims: ResourceClaims,
    /// Epoch of the policy bundle in force when this record was made.
    pub policy_epoch: Epoch,
    /// When the authority reserved.
    pub created_at: UnixSeconds,
    /// Latest time signing may be released for this reservation.
    pub issuance_deadline: UnixSeconds,
}

/// Which point of the authorization flow an [`AuthorityReceipt`] attests.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptKind {
    /// Reservation acquired; signing not yet released.
    Reserved,
    /// Final release: operation is marked possibly issued. Short-lived, session-bound.
    Release,
}

/// Unsigned body of an authority receipt; signature covers
/// `SHA256("OIC/AUTHORITY_RECEIPT/v1" || CanonicalEncode(body))`.
///
/// How to use it: the authority fills it; hash it with
/// `oic_authorization_state::receipt_hash` to verify an [`AuthorityReceipt`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityReceiptBody {
    /// Reserved or Release.
    pub kind: ReceiptKind,
    /// Institution (security root) this record belongs to.
    pub institution_id: InstitutionId,
    /// Environment (`mainnet`, `testnet`, `dev`...) this record belongs to.
    /// Keys and policies never cross environments (I8).
    pub environment_id: EnvironmentId,
    /// Authority epoch that issued it.
    pub authority_epoch: Epoch,
    /// Reservation at the authorization-state authority.
    pub reservation_id: ReservationId,
    /// Version of `reservation_id`; the signer refuses a receipt for any
    /// other version.
    pub reservation_version: u32,
    /// Candidate (one exact unsigned native transaction) this record refers to.
    pub candidate_id: CandidateId,
    /// Revision of `candidate_id`; the pair names one exact candidate.
    pub candidate_revision: u32,
    /// `SHA256("OIC/AUTHORIZATION/v2" || CanonicalEncode(envelope body))`.
    pub envelope_body_hash: Hash32,
    /// Signing session (one backend protocol run) this record is bound to.
    pub signer_session_id: SigningSessionId,
    /// The authority accounts only what it was told. A signer accepts the
    /// receipt only if these three match its own derivation from the native
    /// bytes, so an under-reported claim or another rule cannot get a release.
    /// Hash of the intent the authority registered for this reservation.
    pub intent_hash: Hash32,
    /// Policy rule whose limits the authority charged.
    pub rule_id: String,
    /// `SHA256("OIC/RESOURCE_CLAIMS/v1" || CanonicalEncode(claims))` of the
    /// reserved claims.
    pub claims_hash: Hash32,
    /// Epoch of the policy bundle in force when this record was made.
    pub policy_epoch: Epoch,
    /// Freeze epoch at issue. The signer refuses a Release receipt whose freeze
    /// epoch differs from the Reserved receipt's.
    pub freeze_epoch: Epoch,
    /// When the issuer signed it.
    pub issued_at: UnixSeconds,
    /// After this time the signer refuses the receipt.
    pub expires_at: UnixSeconds,
    /// Ordered commit sequence at the authority; totally orders releases vs freezes.
    pub commit_sequence: u64,
}

/// Authority-signed receipt: [`AuthorityReceiptBody`] plus the signature over
/// `oic_authorization_state::receipt_hash(&body)`.
///
/// How to use it: the signer (`crates/signer/src/verify.rs`) refuses it with
/// `InvalidSignature` unless it is signed by the enrolled authority key over
/// this envelope body, and with `ScopeMismatch` unless it is unexpired and names
/// the same institution, environment, reservation and version, intent, rule,
/// and claims hash the signer derived itself. See
/// `crates/signer/tests/common/mod.rs` and
/// `services/coordinator/tests/coordinator.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityReceipt {
    /// The signed receipt body.
    pub body: AuthorityReceiptBody,
    /// Authority key that signed it.
    pub authority_key_id: KeyId,
    /// Authority signature over the receipt hash.
    pub signature: SignatureBytes,
}

/// Durable record that a signature may now exist (§5.4 step 5).
///
/// How to use it: the authority writes it when it releases signing; after
/// that, the operation keeps its exposure until chain evidence settles it.
/// See `b_signer_failing_after_release_leaves_issuance_unknown_and_exposure_retained`
/// in `services/coordinator/tests/coordinator.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuanceRecord {
    /// Identity of this record.
    pub issuance_id: IssuanceId,
    /// Operation family: the original candidate and every replacement built
    /// for the same intent.
    pub operation_family_id: OperationFamilyId,
    /// Candidate (one exact unsigned native transaction) this record refers to.
    pub candidate_id: CandidateId,
    /// Revision of `candidate_id`; the pair names one exact candidate.
    pub candidate_revision: u32,
    /// Hash of the authorization envelope that was released.
    pub envelope_hash: Hash32,
    /// Signing session (one backend protocol run) this record is bound to.
    pub signer_session_id: SigningSessionId,
    /// Authority commit sequence of the release.
    pub commit_sequence: u64,
    /// When the authority committed it.
    pub committed_at: UnixSeconds,
}

// ---------------------------------------------------------------------------
// Authorization envelope (§3.3)
// ---------------------------------------------------------------------------

/// Chain-enforced validity the adapter expects for the candidate, recorded
/// in the envelope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainValidityConstraints {
    /// Chain-enforced expiry if any (Solana blockhash window end slot, Aptos expiration...).
    pub expires_at_height: Option<u64>,
    /// Human-readable note from the adapter manifest about replacement/expiry behavior.
    pub replacement_rule: String,
}

/// Body of the authorization envelope. `EnvelopeHash` is
/// `SHA256("OIC/AUTHORIZATION/v2" || CanonicalEncode(body))`.
///
/// How to use it: the coordinator assembles it from the approval package,
/// approvals, and reservation; the signer hashes it with
/// `oic_signer::envelope_body_hash`, recomputes every commitment from the
/// materials it was given, and refuses on any mismatch. See
/// `coordinator_forged_envelope_over_unenrolled_materials_is_refused` in
/// `crates/signer/tests/evm.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationEnvelopeBody {
    /// Institution (security root) this record belongs to.
    pub institution_id: InstitutionId,
    /// Environment (`mainnet`, `testnet`, `dev`...) this record belongs to.
    /// Keys and policies never cross environments (I8).
    pub environment_id: EnvironmentId,
    /// Vault (risk tier and policy group) this record belongs to.
    pub vault_id: VaultId,
    /// Chain wallet (one native address bound to one key) this record refers to.
    pub chain_wallet_id: ChainWalletId,
    /// Intent this record serves.
    pub intent_id: IntentId,
    /// `SHA256("OIC/INTENT/v1" || CanonicalEncode(intent))`, computed with
    /// `oic_policy_kernel::intent_hash`.
    pub intent_hash: Hash32,
    /// Operation family: the original candidate and every replacement built
    /// for the same intent.
    pub operation_family_id: OperationFamilyId,
    /// Candidate (one exact unsigned native transaction) this record refers to.
    pub candidate_id: CandidateId,
    /// Revision of `candidate_id`; the pair names one exact candidate.
    pub candidate_revision: u32,
    /// Enrolled chain profile that says how this network's bytes, fees, and
    /// finality are interpreted.
    pub chain_profile_id: ChainProfileId,
    /// Hash of the enrolled chain profile (`ChainProfile::hash` in `oic_adapter_api`).
    pub chain_profile_hash: Hash32,
    /// Distributed key this record is bound to.
    pub key_id: KeyId,
    /// Epoch of `key_id` this record was made under.
    pub key_epoch: Epoch,
    /// `SHA256("OIC/PUBLIC_KEY/v1" || CanonicalEncode(public_key))`, over the
    /// scheme and the key bytes (`oic_signer::public_key_hash`).
    pub public_key_hash: Hash32,
    /// Chain adapter that built or decoded the candidate (`evm`, `solana`...).
    pub adapter_id: AdapterId,
    /// Version of `adapter_id` that built or decoded it.
    pub adapter_version: String,
    /// Hash of the verifier build that decoded the candidate.
    pub verifier_build_hash: Hash32,
    /// Policy bundle that governs this record.
    pub policy_id: PolicyId,
    /// Epoch of the policy bundle in force when this record was made.
    pub policy_epoch: Epoch,
    /// `oic_policy_kernel::policy_hash` of the policy that allowed it.
    pub policy_hash: Hash32,
    /// Destination allowlist version in force.
    pub allowlist_version: u32,
    /// Exact unsigned native transaction bytes.
    pub native_unsigned_bytes: Bytes,
    /// Payloads to sign; the signer re-derives them from the bytes.
    pub native_signing_payloads: Vec<NativeSigningPayload>,
    /// `SHA256("OIC/DECODED_OPERATION/v1" || CanonicalEncode(decoded))`, computed
    /// with `oic_adapter_api::decoded_operation_hash`.
    pub decoded_operation_hash: Hash32,
    /// `SHA256("OIC/EVIDENCE/v1" || CanonicalEncode(evidence))`, computed with
    /// `oic_adapter_api::evidence_hash`.
    pub evidence_bundle_hash: Hash32,
    /// `SHA256("OIC/DESTINATION/v1" || CanonicalEncode(destination without signatures))`
    /// of the exact admin-signed destination version the intent names.
    pub destination_hash: Hash32,
    /// `SHA256("OIC/ASSET/v1" || CanonicalEncode(asset))` of the enrolled
    /// asset the intent names. The signer recomputes this from the supplied
    /// materials, so a coordinator cannot substitute a forged asset record.
    pub asset_hash: Hash32,
    /// `SHA256("OIC/CHAIN_WALLET/v1" || CanonicalEncode(wallet))` of the
    /// enrolled chain wallet; forged wallet records fail the signer's check.
    pub wallet_hash: Hash32,
    /// `SHA256("OIC/VAULT/v1" || CanonicalEncode(vault))` of the enrolled
    /// vault; forged vault records fail the signer's check.
    pub vault_hash: Hash32,
    /// `SHA256("OIC/KEY_DESCRIPTOR/v1" || CanonicalEncode(key))` of the full
    /// enrolled key descriptor (threshold, participants, scheme, networks),
    /// complementing `public_key_hash` which covers only the key bytes.
    pub key_descriptor_hash: Hash32,
    /// Approval grants that satisfy the matched rule.
    pub approval_grants: Vec<ApprovalGrant>,
    /// Authority reservation that charged the budgets.
    pub budget_reservation_id: ReservationId,
    /// Version of `reservation_id`; the signer refuses a receipt for any
    /// other version.
    pub reservation_version: u32,
    /// Native resources reserved.
    pub resource_reservations: Vec<NativeResource>,
    /// Worst-case asset outflows charged.
    pub maximum_asset_outflows: Vec<AssetOutflow>,
    /// Worst-case native fees charged.
    pub maximum_native_fees: Vec<NativeFee>,
    /// Latest time the signer may sign; after it the signer refuses with
    /// `PolicyDenied`.
    pub issuance_deadline: UnixSeconds,
    /// Chain-enforced validity the adapter expects.
    pub expected_chain_validity_constraints: ChainValidityConstraints,
    /// Signing session (one backend protocol run) this record is bound to.
    pub signer_session_id: SigningSessionId,
    /// Signing participants for this session.
    pub participant_set: Vec<ParticipantId>,
}

/// The complete envelope: body plus the authority's reserved receipt. The
/// release receipt is delivered separately at the final release point and is
/// bound to `envelope_body_hash`.
///
/// How to use it: hand it to the signer with the materials; signing waits
/// for the Release receipt. `crates/signer/tests/common/mod.rs` builds one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationEnvelope {
    /// Everything the signer checks.
    pub body: AuthorizationEnvelopeBody,
    /// Authority's Reserved receipt for this envelope.
    pub authorization_state_receipt: AuthorityReceipt,
}

// ---------------------------------------------------------------------------
// Signing session
// ---------------------------------------------------------------------------

/// One backend protocol run for one envelope. Describes the session's key,
/// backend, participants, and envelope; no crate in this workspace builds it
/// yet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningSession {
    /// Identity of this session.
    pub signer_session_id: SigningSessionId,
    /// Key being used.
    pub key_id: KeyId,
    /// Epoch of the key.
    pub key_epoch: Epoch,
    /// Signing backend running the protocol.
    pub backend_id: String,
    /// Participants in the run.
    pub participants: Vec<ParticipantId>,
    /// Hash of the envelope being signed.
    pub envelope_hash: Hash32,
    /// When the record was created.
    pub created_at: UnixSeconds,
}

// ---------------------------------------------------------------------------
// Lifecycle and chain observation (§12)
// ---------------------------------------------------------------------------

/// State of one operation family (RFC 0001 §12). Serializes as
/// SCREAMING_SNAKE_CASE.
///
/// How to use it: ask [`LifecycleState::exposure_retained`] whether budget
/// must stay reserved, and [`LifecycleState::terminal_released`] whether the
/// operation can never again affect the chain. The authority uses them in
/// `crates/authorization-state/src/transition.rs`; see
/// `crates/authorization-state/tests/authority.rs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LifecycleState {
    /// Intent accepted; nothing built yet.
    Draft,
    /// A candidate has been built.
    Built,
    /// The candidate was decoded and verified.
    Verified,
    /// The policy kernel allowed it.
    PolicyEvaluated,
    /// Waiting for approval grants.
    AwaitingApproval,
    /// The authority reserved its claims.
    Reserved,
    /// Envelope assembled and receipted.
    Authorized,
    /// Release committed; a signature may now exist.
    IssuanceCommitted,
    /// The backend is signing.
    Signing,
    /// A signature exists.
    SignatureObserved,
    /// Broadcast to the network.
    Submitted,
    /// Included in a block, not yet final.
    Included,
    /// Final and executed successfully.
    FinalizedSuccess,
    /// Final but execution failed.
    FinalizedFailure,
    /// Refused; no signature was ever issued.
    Rejected,
    /// Approvals expired before issuance.
    ApprovalExpired,
    /// Stopped before any signature could exist.
    AbortedBeforeIssuance,
    /// A signature may exist; outcome unknown.
    IssuanceUnknown,
    /// Submission outcome unknown.
    SubmissionUnknown,
    /// Was included, then reorged out.
    Reorged,
    /// A replacement candidate is in progress.
    ReplacementPending,
    /// Proven never to execute (consumed nonce, expired blockhash...).
    DefinitivelyInvalidated,
}

impl LifecycleState {
    /// True when a signature may exist and exposure must be retained (I5).
    pub fn exposure_retained(self) -> bool {
        use LifecycleState::*;
        matches!(
            self,
            Reserved
                | Authorized
                | IssuanceCommitted
                | Signing
                | SignatureObserved
                | Submitted
                | Included
                | IssuanceUnknown
                | SubmissionUnknown
                | Reorged
                | ReplacementPending
        )
    }

    /// True once the operation can never again produce a chain effect.
    pub fn terminal_released(self) -> bool {
        use LifecycleState::*;
        matches!(
            self,
            FinalizedSuccess | FinalizedFailure | Rejected | ApprovalExpired | AbortedBeforeIssuance | DefinitivelyInvalidated
        )
    }
}

/// How far a rollup (L2) block has settled on its L1 (RFC 0001 §9.4 "L2
/// inclusion versus L1 settlement as distinct fields"). Ordered from least
/// to most settled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum L2Settlement {
    /// Included in an L2 block the sequencer produced, not yet derived from
    /// batch data on L1.
    UnsafeL2,
    /// Its batch data is included on L1, but that L1 block is not final.
    SafeOnL1,
    /// Derived from finalized L1 blocks.
    FinalizedOnL1,
}

/// What a chain source reported about a transaction. Adapters produce these
/// from chain data; see `crates/adapter-evm/tests/adapter.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChainObservation {
    /// The transaction `tx_id` was accepted by `source` at `at`.
    Submitted { tx_id: ChainTxId, source: EvidenceSourceId, at: UnixSeconds },
    /// Included at `state`; `execution_success` and `fee_paid` as reported.
    /// On a rollup, `l2_settlement` says how far the inclusion block has
    /// settled on L1; `None` where inclusion and settlement are one chain.
    Included {
        tx_id: ChainTxId,
        state: StateReference,
        execution_success: bool,
        fee_paid: Amount,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        l2_settlement: Option<L2Settlement>,
    },
    /// Final at `state`; `effects_hash` commits to the decoded effects.
    /// `l2_settlement` as for `Included`.
    Finalized {
        tx_id: ChainTxId,
        state: StateReference,
        execution_success: bool,
        fee_paid: Amount,
        effects_hash: Hash32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        l2_settlement: Option<L2Settlement>,
    },
    /// The block at `previous_state` holding `tx_id` was replaced.
    Reorged { tx_id: ChainTxId, previous_state: StateReference },
    /// Proven never to execute at `state`, for `reason`.
    DefinitivelyInvalidated { reason: String, state: StateReference },
    /// `sources` disagree; `detail` says how. Do not act on either report.
    Conflict { sources: Vec<EvidenceSourceId>, detail: String },
}

// ---------------------------------------------------------------------------
// Audit (§14)
// ---------------------------------------------------------------------------

/// Unsigned body of one audit log entry, hash-chained by
/// `previous_event_hash`.
///
/// How to use it: append through `oic_audit` rather than building it by hand;
/// its `event_hash` is `SHA256("OIC/AUDIT/v1" || CanonicalEncode(body))`. See
/// `crates/audit/tests/audit.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEventBody {
    /// Identity of this event.
    pub event_id: AuditEventId,
    /// Gap-free position in the log.
    pub sequence: u64,
    /// Hash of the previous event; [`Hash32::ZERO`] for the first.
    pub previous_event_hash: Hash32,
    /// When the action happened.
    pub at: UnixSeconds,
    /// Who acted (credential, service).
    pub actor: String,
    /// What was done.
    pub action: String,
    /// Hashes of the objects acted on, by name.
    pub object_commitments: BTreeMap<String, Hash32>,
    /// Policy epoch in force.
    pub policy_epoch: Epoch,
    /// Short operator-facing reason. Never carries secrets.
    pub detail: String,
}

/// A signed audit log entry. Verify it with `oic_audit`; see
/// `crates/audit/tests/audit.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    /// The signed body. Verify `signature` over its domain-separated hash
    /// before reading any field.
    pub body: AuditEventBody,
    /// Service key that signed it.
    pub service_key_id: KeyId,
    /// Signature over the event hash.
    pub signature: SignatureBytes,
}
