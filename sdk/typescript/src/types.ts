/**
 * Wire types of the OIC custody API (`services/api`), as JSON. Field names
 * and shapes follow `services/api/openapi.json` and the Rust types in
 * `oic-domain-types`. Not audited; never use with real funds.
 *
 * How to use: build an {@link Intent} with `transferIntent` and pass these
 * types to {@link OicClient}. Amounts are base-unit decimal strings (u128 does
 * not fit a JS number); byte strings are `0x` hex; hashes are 64 hex chars.
 *
 * Verify: `cd sdk/typescript && npm test`.
 */

/** Base units as a canonical decimal string, such as `"1234567"`. */
export type Amount = string;
/** `0x`-prefixed lowercase hex. */
export type HexBytes = string;
/** 32-byte hash as 64 lowercase hex characters. */
export type Hash32 = string;

export type ApprovalMode = "exact_candidate" | "bounded_direct_transfer";
export type Purpose = "settlement" | "treasury" | "payroll" | "fees" | "internal" | "other";
export type VaultTier = "operating" | "treasury" | "reserve";
export type ApprovalRole = "treasury_approver" | "security_approver" | "administrator" | "automated";

/** A transfer request (`POST /v1/intents`). The same shape moves a native coin, an ERC-20 or an SPL token on any chain: the asset id selects which. */
export interface Intent {
  schema_version: 1;
  intent_id: string;
  institution_id: string;
  environment_id: string;
  vault_id: string;
  chain_wallet_id: string;
  chain_profile_id: string;
  operation: {
    asset_transfer: {
      asset_id: string;
      amount_base_units: Amount;
      destination_id: string;
      destination_version: number;
    };
  };
  constraints: {
    max_network_fee_base_units: Amount;
    approval_mode: ApprovalMode;
    maximum_successful_payments: number;
  };
  purpose: Purpose;
  external_reference: string;
  proposer_credential_id: string;
  created_at: number;
}

export interface SignatureBytes {
  scheme: "ed25519_pure" | "web_authn_es256" | string;
  bytes: HexBytes;
}

/** A signed approval grant. Approvers sign it with their own client (`oic-approve`); the SDK only carries it. */
export interface ApprovalGrant {
  body: {
    grant_id: string;
    institution_id: string;
    environment_id: string;
    vault_id: string;
    intent_id: string;
    intent_hash: Hash32;
    policy_id: string;
    policy_epoch: number;
    scope: unknown;
    approver_credential_id: string;
    approver_role: ApprovalRole;
    issued_at: number;
    expires_at: number;
  };
  signature: SignatureBytes;
}

export interface OicErrorBody {
  code: string;
  detail: string;
}

export interface IntentRecord {
  intent: Intent;
  /** BuiltCandidate: candidate, decoded effects, approval package, preview hash. */
  built: {
    candidate: { candidate_id: string; candidate_revision: number; operation_family_id: string; [k: string]: unknown };
    preview_hash: Hash32;
    package: ApprovalPackage;
    [k: string]: unknown;
  };
  approvals: ApprovalGrant[];
  dispatch: "ready" | "dispatching" | "signed" | "cancelled";
  issuance: ({ signed: { signed: { chain_tx_id: string; [k: string]: unknown } }; [k: string]: unknown }) | null;
  last_error: OicErrorBody | null;
  /** Earlier signed candidates a fee replacement followed, oldest first; their bytes may still execute. Absent when none. */
  superseded?: { built: IntentRecord["built"]; approvals: ApprovalGrant[]; issuance: NonNullable<IntentRecord["issuance"]> }[];
}

/** Everything a candidate was built from; what an approver reviews (`GET /v1/intents/{id}/preview`). */
export interface ApprovalPackage {
  schema_version: number;
  intent: Intent;
  candidate: Record<string, unknown>;
  vault: Vault;
  wallet: ChainWallet;
  key: Record<string, unknown>;
  asset: Record<string, unknown>;
  destination: Record<string, unknown>;
  policy: Record<string, unknown>;
  evidence: Record<string, unknown>;
}

export interface Vault {
  vault_id: string;
  institution_id: string;
  environment_id: string;
  tier: VaultTier;
  policy_id: string;
  display_name: string;
}

/** One chain-native address bound to one key (an "address" in other SDKs). */
export interface ChainWallet {
  chain_wallet_id: string;
  vault_id: string;
  chain_profile_id: string;
  network_id: string;
  key_id: string;
  key_epoch: number;
  address: HexBytes;
  address_display: string;
  active: boolean;
}

export interface Balances {
  chain_wallet_id: string;
  balances: Array<Record<string, unknown> & { asset_id: string }>;
  cursor: unknown;
}

export type LifecycleState =
  | "DRAFT" | "BUILT" | "VERIFIED" | "POLICY_EVALUATED" | "AWAITING_APPROVAL" | "RESERVED" | "AUTHORIZED"
  | "ISSUANCE_COMMITTED" | "SIGNING" | "SIGNATURE_OBSERVED" | "SUBMITTED" | "INCLUDED" | "FINALIZED_SUCCESS"
  | "FINALIZED_FAILURE" | "REJECTED" | "APPROVAL_EXPIRED" | "ABORTED_BEFORE_ISSUANCE" | "ISSUANCE_UNKNOWN"
  | "SUBMISSION_UNKNOWN" | "REORGED" | "REPLACEMENT_PENDING" | "DEFINITIVELY_INVALIDATED";

/** States after which an operation no longer changes on its own. */
export const FINAL_STATES: readonly LifecycleState[] = [
  "FINALIZED_SUCCESS", "FINALIZED_FAILURE", "REJECTED", "APPROVAL_EXPIRED", "ABORTED_BEFORE_ISSUANCE", "DEFINITIVELY_INVALIDATED",
];

export interface Operation {
  operation_family_id: string;
  lifecycle: LifecycleState;
  issuance: unknown;
  submission: unknown;
}

/** A signed lifecycle event (`GET /v1/events`, webhook bodies). Verify `signature` against the pinned event key, never against headers. */
export interface LifecycleEvent {
  body: { event_id: string; sequence: number; institution_id: string; environment_id: string; at: number; kind: Record<string, unknown> };
  signing_key_id: string;
  signature: SignatureBytes;
}

export type WebhookKind =
  | "operation_state_changed" | "movement_observed" | "case_opened" | "case_resolved"
  | "workflow_state_changed" | "checkpoint_published" | "policy_activated" | "destination_activated";

export interface WebhookRequest {
  subscription_id: string;
  /** `https://`, or `http://` on a loopback host. */
  url: string;
  /** Empty delivers every kind. */
  kinds: WebhookKind[];
  after_sequence?: number;
}

export interface WebhookSubscription {
  subscription_id: string;
  institution_id: string;
  url: string;
  kinds: string[];
  acknowledged_sequence: number;
  active: boolean;
  created_at: number;
}

/** A screening or co-signer verdict the D1 authority recorded (`GET /v1/intents/{id}/checks`). */
export interface RecordedCheck {
  verdict: { kind: "screening" | "cosigner"; outcome: "pass" | "fail" | "unavailable"; config_hash: Hash32; detail: string };
  recorded_at: number;
  commit_sequence: number;
}

/** `GET /v1/export`: operational records plus a signed authority checkpoint. */
export interface AuditExport {
  schema_version: 1;
  operations: Record<string, unknown>;
  authority: Record<string, unknown>;
}

/** One administrator's signature over a proposal's `signed_hash`. */
export interface CredentialSignature {
  credential_id: string;
  signature: SignatureBytes;
}

/** Ed25519 public key as its 32 bytes (how the API serializes signer keys). */
export type Ed25519PublicKey = number[];

/** Who signers take D1 receipts and approvals from; administrators come from the {@link AdminRoster}. */
export interface SignerGovernance {
  authority_key_id: string;
  authority_pubkey: Ed25519PublicKey;
  approvers: Array<{ credential_id: string; person_id: string; verifying_key: { ed25519: Ed25519PublicKey } | Record<string, unknown>; role: ApprovalRole }>;
}

/**
 * What every signer accepts (`oic_signer::SignerTrustConfig`): its
 * governance, verifier builds, chain profiles and the delay for widening
 * changes, signed by the signer administrators.
 */
export interface SignerTrustConfig {
  institution_id: string;
  environment_id: string;
  config_epoch: number;
  /** `signer_trust_hash` of the configuration one epoch below; `null` at epoch 1. */
  previous_config_hash: Hash32 | null;
  governance: SignerGovernance;
  /** Adapter id to accepted verifier build hashes. */
  accepted_verifier_builds: Record<string, Hash32[]>;
  chain_profiles: Array<Record<string, unknown>>;
  privilege_expansion_delay_seconds: number;
  /** Empty in a proposal body: administrators sign through approvals. */
  administrative_signatures: CredentialSignature[];
}

/**
 * The administrative keys and quorum the D1 authority and every signer hold
 * (`oic_policy_kernel::AdminRoster`), signed by a quorum of the roster in
 * force and of its own administrators.
 */
export interface AdminRoster {
  institution_id: string;
  environment_id: string;
  roster_epoch: number;
  /** `admin_roster_hash` of the roster one epoch below; `null` at epoch 1. */
  previous_roster_hash: Hash32 | null;
  /** `[credential_id, public key]` pairs; credential ids are unique. */
  admin_keys: Array<[string, Ed25519PublicKey]>;
  admin_quorum: number;
  /** Empty in a proposal body: administrators sign through approvals. */
  administrative_signatures: CredentialSignature[];
}

/** Before/after diff of a configuration change. */
export interface ConfigDiff {
  entries: Array<{ path: string; before: string | null; after: string | null; widens: boolean }>;
  direction: "widening" | "narrowing";
}

export type ProposalState =
  | "pending_approvals"
  | { scheduled: { activates_at: number } }
  | { active: { at: number; commit_sequence: number | null } }
  | { rejected: { reason: string } };

/** A privileged configuration change (`GET /v1/configuration-proposals/{id}`). */
export interface ConfigurationProposal {
  proposal_id: string;
  /** `{ signer_trust: { config, min_signatures? } }`, `{ admin_roster: { roster } }`, `{ enrollment: { enrollment, min_signatures } }`, `{ destination: { destination, min_signatures? } }`, `{ policy: { bundle, min_signatures? } }`, `{ wallet }`, `{ recovery_ceremony }`, `{ approval_credential }` or `{ asset }`. */
  change: { signer_trust: { config: SignerTrustConfig } } | { admin_roster: { roster: AdminRoster } } | Record<string, unknown>;
  /** The 32 bytes administrators sign with Ed25519. */
  signed_hash: Hash32;
  diff: ConfigDiff;
  proposed_by: string;
  proposed_at: number;
  signatures: CredentialSignature[];
  state: ProposalState;
}

/** `GET /v1/signer-trust`: the configuration in force and the proposals not yet in force. */
export interface SignerTrustStatus {
  current: SignerTrustConfig;
  pending: ConfigurationProposal[];
}

/** `GET /v1/admin-roster`: the roster in force, the one the authority holds scheduled, and the proposals not yet in force. */
export interface AdminRosterStatus {
  current: AdminRoster;
  scheduled: { roster: AdminRoster; roster_hash: Hash32; scheduled_at: number; activates_at: number; commit_sequence: number } | null;
  pending: ConfigurationProposal[];
}
