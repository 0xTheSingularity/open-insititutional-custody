/**
 * `OicClient`: a typed client over every custody route of `services/api`
 * that an integrator needs: vaults, addresses (chain wallets), balances,
 * transfers (native, ERC-20 and SPL alike), approvals, screening and
 * co-signer verdicts, configuration proposals including signer trust and
 * signer governance, webhooks and audit export. Not audited; never use with
 * real funds. Mainnet stays refused by the server unless `mainnet_enabled` is on.
 *
 * How to use:
 *
 * ```ts
 * const oic = new OicClient({ baseUrl: "http://127.0.0.1:8787", token: process.env.OIC_TOKEN! });
 * const record = await oic.createTransfer(transferIntent({ ... }), "invoice-42");
 * await oic.approve(record.intent.intent_id, grantFromYourApprover);
 * await oic.submit(record.intent.intent_id);
 * const final = await oic.waitForFinal(record.built.candidate.operation_family_id);
 * ```
 *
 * Every non-2xx answer throws an {@link OicApiError} carrying the server's
 * `code` (such as `APPROVAL_REQUIRED` or `POLICY_DENIED`) and HTTP status.
 * The client never holds keys and never signs: approvers sign grants with
 * their own client and the server signs only after policy, screening, the
 * co-signer and the approval quorum pass.
 *
 * Verify: `cd sdk/typescript && npm test`.
 */
import {
  FINAL_STATES,
  type ApprovalGrant,
  type ApprovalPackage,
  type AuditExport,
  type Balances,
  type ChainWallet,
  type ConfigurationProposal,
  type AdminRoster,
  type AdminRosterStatus,
  type CredentialSignature,
  type Intent,
  type IntentRecord,
  type LifecycleEvent,
  type LifecycleState,
  type Operation,
  type OicErrorBody,
  type RecordedCheck,
  type SignerTrustConfig,
  type SignerTrustStatus,
  type Vault,
  type WebhookRequest,
  type WebhookSubscription,
} from "./types.ts";

/** A refusal from the API: `code` is the server's error code, `status` the HTTP status. */
export class OicApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly detail: string;
  constructor(status: number, code: string, detail: string) {
    super(`${status} ${code}: ${detail}`);
    this.name = "OicApiError";
    this.status = status;
    this.code = code;
    this.detail = detail;
  }
}

export interface OicClientOptions {
  /**
   * Origin of the API: `https://...`, or `http://` only on `localhost`,
   * `127.0.0.1` or `[::1]` for local development, so the token never crosses
   * a network in cleartext.
   */
  baseUrl: string;
  /** Bearer token; its scopes decide which calls succeed. */
  token: string;
  /** Replacement `fetch`, for tests or proxies. Defaults to the global one. */
  fetch?: typeof fetch;
}

export class OicClient {
  private readonly baseUrl: string;
  private readonly fetchImpl: typeof fetch;
  private readonly options: OicClientOptions;

  constructor(options: OicClientOptions) {
    const origin = new URL(options.baseUrl);
    const local = ["localhost", "127.0.0.1", "[::1]"].includes(origin.hostname);
    if (origin.username || origin.password || !(origin.protocol === "https:" || (origin.protocol === "http:" && local))) {
      throw new TypeError("baseUrl must be https://, or http:// on localhost, 127.0.0.1 or [::1], without userinfo");
    }
    this.options = options;
    this.baseUrl = options.baseUrl.replace(/\/+$/, "");
    this.fetchImpl = options.fetch ?? fetch;
  }

  private async request<T>(method: string, path: string, body?: unknown, idempotencyKey?: string, signal?: AbortSignal): Promise<T> {
    const headers: Record<string, string> = { authorization: `Bearer ${this.options.token}` };
    if (body !== undefined) headers["content-type"] = "application/json";
    if (idempotencyKey !== undefined) headers["idempotency-key"] = idempotencyKey;
    const response = await this.fetchImpl(`${this.baseUrl}${path}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal,
    });
    const text = await response.text();
    let parsed: unknown = null;
    try {
      parsed = text ? JSON.parse(text) : null;
    } catch {
      // A proxy or gateway can answer with plain text, such as a 502 "Bad Gateway".
      throw new OicApiError(response.status, response.ok ? "INVALID_RESPONSE" : "HTTP_ERROR", text);
    }
    if (!response.ok) {
      const e = (parsed ?? {}) as Partial<OicErrorBody>;
      throw new OicApiError(response.status, e.code ?? "HTTP_ERROR", e.detail ?? text);
    }
    return parsed as T;
  }

  /** `.` and `..` are valid ids, but URL parsing resolves them (even as `%2E`), so a route built from one would miss. */
  private static id(value: string): string {
    if (value === "." || value === "..") throw new TypeError(`identifier "${value}" cannot be used in an API route`);
    return encodeURIComponent(value);
  }

  // Vaults and addresses ---------------------------------------------------

  /** `POST /v1/vaults` (administer): create a vault. */
  createVault(vault: Vault): Promise<Vault> {
    return this.request("POST", "/v1/vaults", vault);
  }

  /** `GET /v1/wallets/{id}` (read): one chain-native address and its key binding. */
  getWallet(chainWalletId: string): Promise<ChainWallet> {
    return this.request("GET", `/v1/wallets/${OicClient.id(chainWalletId)}`);
  }

  /** `POST /v1/vaults/{id}/wallets` (administer): propose enrolling a wallet; it activates after its configuration proposal. */
  enrollWallet(vaultId: string, wallet: ChainWallet, key: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.request("POST", `/v1/vaults/${OicClient.id(vaultId)}/wallets`, { wallet, key });
  }

  /** `GET /v1/wallets/{id}/balances` (read): reconciled holdings per asset on the wallet's network. */
  getBalances(chainWalletId: string): Promise<Balances> {
    return this.request("GET", `/v1/wallets/${OicClient.id(chainWalletId)}/balances`);
  }

  // Transfers --------------------------------------------------------------

  /** `POST /v1/intents` (propose): build a transfer. Repeating the same intent and key returns the same candidate. */
  createTransfer(intent: Intent, idempotencyKey: string): Promise<IntentRecord> {
    OicClient.id(intent.intent_id);
    return this.request("POST", "/v1/intents", intent, idempotencyKey);
  }

  /** `GET /v1/intents/{id}` (read). */
  getTransfer(intentId: string): Promise<IntentRecord> {
    return this.request("GET", `/v1/intents/${OicClient.id(intentId)}`);
  }

  /** `GET /v1/intents/{id}/preview` (read): the approval package an approver reviews and signs over. */
  getPreview(intentId: string): Promise<ApprovalPackage> {
    return this.request("GET", `/v1/intents/${OicClient.id(intentId)}/preview`);
  }

  /** `POST /v1/intents/{id}/submit` (submit): sign and broadcast once approvals, screening and any co-signer pass. Retrying after a lost answer resubmits the same signed bytes. */
  submit(intentId: string): Promise<IntentRecord> {
    return this.request("POST", `/v1/intents/${OicClient.id(intentId)}/submit`);
  }

  /** `POST /v1/intents/{id}/cancel` (propose): cancel before dispatch; after signing it is only a request (see `buildCancellation`). */
  cancel(intentId: string): Promise<IntentRecord> {
    return this.request("POST", `/v1/intents/${OicClient.id(intentId)}/cancel`);
  }

  /** `POST /v1/intents/{id}/replacement` (propose): build a higher-fee revision of a signed candidate; approve and submit it like the first. */
  replace(intentId: string): Promise<IntentRecord> {
    return this.request("POST", `/v1/intents/${OicClient.id(intentId)}/replacement`);
  }

  /** `POST /v1/intents/{id}/cancellation` (propose): build a same-resource cancellation of a signed candidate (EVM: 0-value self-transfer at its nonce); approve it exactly and submit it. */
  buildCancellation(intentId: string): Promise<IntentRecord> {
    return this.request("POST", `/v1/intents/${OicClient.id(intentId)}/cancellation`);
  }

  // Approvals and pre-sign checks -------------------------------------------

  /** `POST /v1/intents/{id}/approvals` (approve): record a grant the approver signed with its own key. */
  approve(intentId: string, grant: ApprovalGrant): Promise<IntentRecord> {
    return this.request("POST", `/v1/intents/${OicClient.id(intentId)}/approvals`, grant);
  }

  /** `GET /v1/intents/{id}/checks` (read): screening and co-signer verdicts. */
  getChecks(intentId: string): Promise<RecordedCheck[]> {
    return this.request("GET", `/v1/intents/${OicClient.id(intentId)}/checks`);
  }

  /** `POST /v1/intents/{id}/screening` (propose): screen again after an `unavailable` verdict. */
  rescreen(intentId: string): Promise<RecordedCheck[]> {
    return this.request("POST", `/v1/intents/${OicClient.id(intentId)}/screening`);
  }

  // Operations -------------------------------------------------------------

  /** `GET /v1/operations/{family}` (read). */
  getOperation(operationFamilyId: string): Promise<Operation> {
    return this.request("GET", `/v1/operations/${OicClient.id(operationFamilyId)}`);
  }

  /** `POST /v1/operations/{family}/refresh` (broadcast or submit): poll chain evidence once. */
  refresh(operationFamilyId: string, signal?: AbortSignal): Promise<LifecycleState> {
    return this.request("POST", `/v1/operations/${OicClient.id(operationFamilyId)}/refresh`, undefined, undefined, signal);
  }

  /**
   * Refresh until the operation reaches a final state. Rejects once
   * `timeoutMs` passes, including while a refresh request is still pending.
   */
  async waitForFinal(operationFamilyId: string, { timeoutMs = 60_000, intervalMs = 500 } = {}): Promise<LifecycleState> {
    const deadline = Date.now() + timeoutMs;
    let state: LifecycleState | undefined;
    for (;;) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) throw new Error(`operation ${operationFamilyId} not final after ${timeoutMs} ms (last state ${state ?? "unknown"})`);
      // A referenced timer, unlike AbortSignal.timeout, keeps the event loop
      // alive until the deadline even when nothing else is pending.
      const abort = new AbortController();
      const timer = setTimeout(() => abort.abort(new Error(`operation ${operationFamilyId} not final after ${timeoutMs} ms`)), remaining);
      try {
        state = await this.refresh(operationFamilyId, abort.signal);
      } finally {
        clearTimeout(timer);
      }
      if (FINAL_STATES.includes(state)) return state;
      await new Promise((r) => setTimeout(r, Math.min(intervalMs, Math.max(0, deadline - Date.now()))));
    }
  }

  // Webhooks, events and audit export --------------------------------------

  /** `POST /v1/webhooks` (audit on every vault): subscribe to signed lifecycle events. */
  subscribeWebhook(request: WebhookRequest): Promise<WebhookSubscription> {
    return this.request("POST", "/v1/webhooks", request);
  }

  /** `GET /v1/webhooks/{id}` (audit). */
  getWebhook(subscriptionId: string): Promise<WebhookSubscription> {
    return this.request("GET", `/v1/webhooks/${OicClient.id(subscriptionId)}`);
  }

  /** `GET /v1/events?after=&limit=` (read on every vault): signed events in sequence order. */
  events(after = 0, limit = 100): Promise<LifecycleEvent[]> {
    return this.request("GET", `/v1/events?after=${after}&limit=${limit}`);
  }

  /** `GET /v1/export` (read on every vault): operational records and a signed authority checkpoint, for audit. */
  exportAudit(): Promise<AuditExport> {
    return this.request("GET", "/v1/export");
  }

  // Configuration proposals ------------------------------------------------

  /** `GET /v1/configuration-proposals/{id}` (read on the governed vaults): diff, signatures and state. */
  async getConfigurationProposal(proposalId: string): Promise<ConfigurationProposal> {
    return this.request("GET", `/v1/configuration-proposals/${OicClient.id(proposalId)}`);
  }

  /** `POST /v1/configuration-proposals/{id}/approvals` (administer): add one administrator's signature over `signed_hash`, signed with the administrator's own key. */
  async approveConfigurationProposal(proposalId: string, signature: CredentialSignature): Promise<ConfigurationProposal> {
    return this.request("POST", `/v1/configuration-proposals/${OicClient.id(proposalId)}/approvals`, signature);
  }

  /** `POST /v1/configuration-proposals/{id}/activate` (administer): apply a scheduled change once its delay passed (409 `POLICY_DENIED` before). */
  async activateConfigurationProposal(proposalId: string): Promise<ConfigurationProposal> {
    return this.request("POST", `/v1/configuration-proposals/${OicClient.id(proposalId)}/activate`);
  }

  /** `GET /v1/signer-trust` (read on every vault): the signer trust configuration in force and its pending proposals. */
  async getSignerTrust(): Promise<SignerTrustStatus> {
    return this.request("GET", "/v1/signer-trust");
  }

  /** `GET /v1/signer-trust/proposals` (read on every vault): every signer trust proposal, oldest first. */
  async listSignerTrustProposals(): Promise<ConfigurationProposal[]> {
    return this.request("GET", "/v1/signer-trust/proposals");
  }

  /**
   * `POST /v1/signer-trust/proposals` (administer on every vault): propose the
   * next signer trust configuration, unsigned, one epoch above the one in
   * force and naming its hash. Governance changes (admin keys, quorum, D1
   * authority key, approvers) appear in `diff` under `governance.*`; a
   * widening change waits for the signer trust's own delay after quorum.
   */
  async proposeSignerTrust(config: SignerTrustConfig): Promise<ConfigurationProposal> {
    return this.request("POST", "/v1/signer-trust/proposals", config);
  }

  /** `GET /v1/admin-roster` (read on every vault): the admin roster in force, any scheduled roster, and pending proposals. */
  async getAdminRoster(): Promise<AdminRosterStatus> {
    return this.request("GET", "/v1/admin-roster");
  }

  /** `GET /v1/admin-roster/proposals` (read on every vault): every admin roster proposal, oldest first. */
  async listAdminRosterProposals(): Promise<ConfigurationProposal[]> {
    return this.request("GET", "/v1/admin-roster/proposals");
  }

  /**
   * `POST /v1/admin-roster/proposals` (administer on every vault): propose the
   * next admin roster, unsigned, one epoch above the one in force and naming
   * its hash. Adding an administrator or lowering the quorum widens and waits
   * for the policy's delay; removing one or raising the quorum narrows and
   * applies at quorum.
   */
  async proposeAdminRoster(roster: AdminRoster): Promise<ConfigurationProposal> {
    return this.request("POST", "/v1/admin-roster/proposals", roster);
  }

  /**
   * `POST /v1/material-enrollment/proposals` (administer on every vault):
   * re-sign the material enrollment in force one epoch up, pending until
   * `minSignatures` administrators signed, so a higher roster quorum can follow.
   */
  async proposeEnrollmentResign(minSignatures: number): Promise<ConfigurationProposal> {
    return this.request("POST", "/v1/material-enrollment/proposals", { min_signatures: minSignatures });
  }

  /**
   * `POST /v1/signer-trust/resign` (administer on every vault): re-sign the
   * signer trust configuration in force one epoch up, pending until
   * `minSignatures` administrators signed. Do this,
   * {@link proposeEnrollmentResign} and {@link proposePolicyResign} before
   * raising the roster's quorum.
   */
  async proposeSignerTrustResign(minSignatures: number): Promise<ConfigurationProposal> {
    return this.request("POST", "/v1/signer-trust/resign", { min_signatures: minSignatures });
  }

  /**
   * `POST /v1/policies/resign` (administer on every vault): re-sign the
   * active policy one epoch up, pending until `minSignatures` administrators
   * signed. Do this before raising the roster's quorum or removing an
   * administrator who signed the active policy.
   */
  async proposePolicyResign(minSignatures: number): Promise<ConfigurationProposal> {
    return this.request("POST", "/v1/policies/resign", { min_signatures: minSignatures });
  }

  /**
   * `POST /v1/destinations/resign` (administer on every vault): re-sign
   * enrolled `version` of `destinationId` (the newest enrolled one when
   * omitted) unchanged, pending until `minSignatures` administrators signed.
   * Do this for every enrolled version before raising the roster's quorum
   * or removing an administrator who signed the destination.
   */
  async proposeDestinationResign(destinationId: string, minSignatures: number, version?: number): Promise<ConfigurationProposal> {
    return this.request("POST", "/v1/destinations/resign", { destination_id: destinationId, min_signatures: minSignatures, ...(version === undefined ? {} : { version }) });
  }
}

export interface TransferParams {
  intentId: string;
  institutionId: string;
  environmentId: string;
  wallet: Pick<ChainWallet, "vault_id" | "chain_wallet_id" | "chain_profile_id">;
  /** Registry asset id: a native coin, an ERC-20 or an SPL token. */
  assetId: string;
  amountBaseUnits: bigint | string;
  destinationId: string;
  destinationVersion: number;
  maxNetworkFeeBaseUnits: bigint | string;
  proposerCredentialId: string;
  externalReference: string;
  purpose?: Intent["purpose"];
  approvalMode?: Intent["constraints"]["approval_mode"];
  /** Unix seconds; defaults to now. */
  createdAt?: number;
}

/**
 * Build a transfer {@link Intent}. The same call moves a native coin, an
 * ERC-20 or an SPL token on any chain: `assetId` and the wallet decide which.
 * Amounts accept `bigint` so 18-decimal values stay exact.
 */
export function transferIntent(p: TransferParams): Intent {
  return {
    schema_version: 1,
    intent_id: p.intentId,
    institution_id: p.institutionId,
    environment_id: p.environmentId,
    vault_id: p.wallet.vault_id,
    chain_wallet_id: p.wallet.chain_wallet_id,
    chain_profile_id: p.wallet.chain_profile_id,
    operation: {
      asset_transfer: {
        asset_id: p.assetId,
        amount_base_units: p.amountBaseUnits.toString(),
        destination_id: p.destinationId,
        destination_version: p.destinationVersion,
      },
    },
    constraints: {
      max_network_fee_base_units: p.maxNetworkFeeBaseUnits.toString(),
      approval_mode: p.approvalMode ?? "exact_candidate",
      maximum_successful_payments: 1,
    },
    purpose: p.purpose ?? "settlement",
    external_reference: p.externalReference,
    proposer_credential_id: p.proposerCredentialId,
    created_at: p.createdAt ?? Math.floor(Date.now() / 1000),
  };
}
