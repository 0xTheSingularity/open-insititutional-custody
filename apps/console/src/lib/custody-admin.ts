/**
 * Custody administration through the console: look a token up on chain,
 * propose enrolling it, propose a policy change, and sign either once the
 * console's admin quorum approved it.
 *
 * How to use: set `OIC_CONSOLE_CUSTODY_ADMIN_TOKEN` to a custody bearer
 * with `read` and `administer` (the stack's administrator token); without
 * it these routes answer 503. An admin posts `assets/lookup`, then
 * `assets/proposals` or `policies/proposals`. Each proposal opens a console
 * admin change (`kind: "custody"`) with the proposer's approval. When a
 * second admin approves it with a passkey at `/team/pending`, the console
 * calls `configuration-proposals/{id}/sign`, which has the stack's
 * development admin keys (`OIC_CONSOLE_CUSTODY_ADMIN_SIGNERS`, default
 * `local-admin-1,local-admin-2`) sign the proposal's hash. A widening
 * change then waits for the policy's delay; once it is due, an admin posts
 * `configuration-proposals/{id}/activate` to put it in force. When the
 * console change for a still-pending proposal expired or was rejected, a
 * member with `config.request` posts `configuration-proposals/{id}/reopen`
 * to open a new console quorum for the same proposal. Activating a change
 * that a newer policy superseded comes back rejected, and the console
 * answers 409 with the reason instead of reporting it in force. Upstream error
 * details are never reflected; each known code gets an explanation written
 * here. Every call is written to the console audit log before it is sent.
 *
 * **Not audited; never use with real funds.** The development admin keys
 * live with the local stack; a production deployment needs each admin's
 * own key.
 *
 * Verify: `npm test -- --test-name-pattern "token"` in `apps/console`.
 */
import type { DatabaseSync } from "node:sqlite";
import { randomBytes } from "node:crypto";
import { addressBytes } from "./addresses";
import { AuthError, audit, authenticate, requireCapability, type Principal } from "./auth";
import type { Capability } from "./roles";
import { ADMIN_QUORUM, custodyQuorumMet, custodyVoters, proposeCustodyChange, proposeUnfreezeChange, unfreezeQuorumMet, approvedAdminPeople, approvedApprovalKey, type ApproverEnrollment } from "./admin-changes";
import type { PolicyDraft } from "./console-routes";
import { custodyConfig } from "./custody-server";
import { validateDraft, type ActivePolicy } from "./policy";
import { getRecord, openStore, putRecord } from "./store";

const TIMEOUT_MS = 30000;
const MAX_BODY = 256 * 1024;
const headers = { "Content-Type": "application/json", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" };
const fail = (status: number, error: string) => Response.json({ error }, { status, headers });
const BEARER = /^[A-Za-z0-9._~+/-]+=*$/;
const PROPOSAL = /^cfg-[0-9a-f]{8,128}$/;

/** What each refusal code means for these routes. */
const explain: Record<string, string> = {
  INVALID_REQUEST: "The custody service refused the request: check the network, address, id and symbol.",
  UNSUPPORTED_CAPABILITY: "The custody service cannot do this yet (no token reader for that network, or no material enrollment installed).",
  POLICY_DENIED: "Refused by policy: the token is watch only (Token-2022 or transfer fees), or the change is weaker than the mainnet floor.",
  CONFLICT: "Already enrolled or already proposed. A proposal whose console approval expired or was rejected can be opened for approval again from its row on Tokens.",
  STALE_EVIDENCE: "The network node did not answer. Try again.",
  STALE_POLICY: "A newer policy is active; reload and edit that one.",
  SCOPE_MISMATCH: "The console's custody admin credential lacks the administer permission on every vault.",
  NOT_FOUND: "The custody service does not know this record.",
  APPROVAL_REQUIRED: "The custody admin quorum is not met yet.",
  INVALID_SIGNATURE: "A custody admin signature was refused.",
  NODE_HALTED: "Too few signers are running: their domains halted them.",
};

type Route = {
  method: "GET" | "POST";
  capability: Capability;
  upstream: string;
  kind: "lookup" | "destination" | "asset" | "policy" | "read" | "sign" | "activate" | "reopen" | "draft" | "freeze" | "lift-request" | "lift" | "webhooks" | "webhook" | "credentials" | "credential" | "revoke" | "drill" | "approval-key" | "admin-people" | "take-over";
  id?: string;
  /** Freeze routes: `global` or the vault id. */
  scope?: string;
};

const VAULT = /^[A-Za-z0-9_-]{1,128}$/;
const CREDENTIAL = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const SCOPES = ["read", "propose", "approve", "submit", "broadcast", "audit", "reconcile"];

function route(path: string, method: string): Route | null {
  const draft = /^policy-drafts\/([a-z0-9-]{1,64})\/propose$/.exec(path);
  if (draft && method === "POST") return { method, capability: "config.request", upstream: "/v1/policies/proposals", kind: "draft", id: draft[1] };
  if (path === "webhooks") {
    if (method === "GET") return { method, capability: "admin.read", upstream: "/v1/webhooks", kind: "webhooks" };
    if (method === "POST") return { method, capability: "config.request", upstream: "/v1/webhooks", kind: "webhook" };
  }
  if (path === "api-credentials" && method === "GET") return { method, capability: "admin.read", upstream: "/v1/api-credentials", kind: "credentials" };
  if (path === "api-credentials/proposals" && method === "POST") return { method, capability: "config.request", upstream: "/v1/api-credentials/proposals", kind: "credential" };
  const revoke = /^api-credentials\/([^/]+)\/revocations$/.exec(path);
  if (revoke && method === "POST") {
    const id = decodeURIComponent(revoke[1]);
    // Any id the API enrolls (1 to 128 printable ASCII characters without
    // spaces) can be revoked, including ones enrolled outside the console.
    if (!/^[\x21-\x7e]{1,128}$/.test(id) || id === "." || id === "..") return null;
    return { method, capability: "config.request", upstream: `/v1/api-credentials/${encodeURIComponent(id)}/revocations`, kind: "revoke", id };
  }
  if (path === "admin-people" && method === "GET") return { method, capability: "admin.read", upstream: "/local/v1/admin-people", kind: "admin-people" };
  const people = /^admin-people\/(chg-[0-9a-f]{12})\/apply$/.exec(path);
  if (people && method === "POST") return { method, capability: "people.manage", upstream: "/local/v1/admin-people", kind: "take-over", id: people[1] };
  if (path === "recovery-drills" && method === "POST") return { method, capability: "recovery.record", upstream: "/v1/recovery-drills", kind: "drill" };
  const freeze = /^freezes\/(global|vaults\/([^/]+))(\/lift-request|\/lift)?$/.exec(path);
  if (freeze && method === "POST") {
    const vault = freeze[2] === undefined ? null : decodeURIComponent(freeze[2]);
    if (vault !== null && !VAULT.test(vault)) return null;
    const scope = vault ?? "global";
    const base = vault === null ? "/local/v1/halt" : `/local/v1/vaults/${encodeURIComponent(vault)}`;
    if (!freeze[3]) return { method, capability: "freeze.respond", upstream: vault === null ? base : `${base}/freeze`, kind: "freeze", scope };
    if (freeze[3] === "/lift-request") return { method, capability: "people.manage", upstream: "/v1/freezes", kind: "lift-request", scope };
    return { method, capability: "people.manage", upstream: vault === null ? `${base}/lift` : `${base}/unfreeze`, kind: "lift", scope };
  }
  if (method === "POST" && path === "assets/lookup") return { method, capability: "config.request", upstream: "/v1/assets/lookup", kind: "lookup" };
  if (method === "POST" && path === "assets/proposals") return { method, capability: "config.request", upstream: "/v1/assets/proposals", kind: "asset" };
  if (method === "POST" && path === "destinations/proposals") return { method, capability: "config.request", upstream: "/v1/destinations/proposals", kind: "destination" };
  if (method === "POST" && path === "policies/proposals") return { method, capability: "config.request", upstream: "/v1/policies/proposals", kind: "policy" };
  const key = /^approval-keys\/(chg-[0-9a-f]{12})\/enroll$/.exec(path);
  if (key && method === "POST") return { method, capability: "people.manage", upstream: "/v1/approval-credentials/enrollments", kind: "approval-key", id: key[1] };
  const [resource, id, action] = path.split("/");
  if (resource !== "configuration-proposals" || !id || !PROPOSAL.test(id)) return null;
  if (method === "GET" && action === undefined) return { method, capability: "admin.read", upstream: `/v1/configuration-proposals/${id}`, kind: "read", id };
  if (method === "POST" && action === "sign") return { method, capability: "people.manage", upstream: `/local/v1/configuration-proposals/${id}/approve`, kind: "sign", id };
  if (method === "POST" && action === "reopen") return { method, capability: "config.request", upstream: `/v1/configuration-proposals/${id}`, kind: "reopen", id };
  if (method === "POST" && action === "activate") return { method, capability: "people.manage", upstream: `/v1/configuration-proposals/${id}/activate`, kind: "activate", id };
  return null;
}

/** Whether `path` is one of these admin routes (`custody-server.ts` hands them here). */
export function isCustodyAdminPath(path: string, method = "GET"): boolean {
  // Reading drills is a plain read through the read bearer (custody-server.ts).
  if (path === "recovery-drills") return method === "POST";
  return /^(approval-keys\/[^/]+\/enroll|admin-people(\/[^/]+\/apply)?|api-credentials(\/proposals|\/[^/]+\/revocations)?|assets\/lookup|assets\/proposals|destinations\/proposals|policies\/proposals|configuration-proposals\/[^/]+(\/sign|\/activate|\/reopen)?|policy-drafts\/[^/]+\/propose|webhooks|freezes\/(global|vaults\/[^/]+)(\/lift-request|\/lift)?)$/.test(path);
}

/** A freeze in force as `GET /v1/freezes` lists it; `scope` is `"global"` or `{ vault: { vault_id } }`. */
type FreezeView = { scope: unknown; at_commit_sequence: number; by: string; reason: string; unfreeze_hash: string };

/** `global` or the vault id of a listed freeze. */
export function freezeScopeKey(scope: unknown): string | null {
  if (scope === "global") return "global";
  const id = (scope as { vault?: { vault_id?: unknown } } | null)?.vault?.vault_id;
  return typeof id === "string" ? id : null;
}

const plain = (v: unknown, max: number) =>
  typeof v === "string" && v.trim().length > 0 && v.length <= max && !/[\u0000-\u001f\u007f]/.test(v) ? v.trim() : null;

/** Rebuild the upstream body from the fields each route allows. */
function upstreamBody(kind: Route["kind"], value: Record<string, unknown>): Record<string, unknown> {
  const text = (key: string, max: number, optional = false) => {
    const v = value[key];
    if (optional && (v === undefined || v === null || v === "")) return undefined;
    if (typeof v !== "string" || !v.trim() || v.length > max || /[\u0000-\u001f\u007f]/.test(v)) throw new AuthError(422, `Enter ${key.replace("_", " ")}.`);
    return v.trim();
  };
  if (kind === "lookup") return { network_id: text("network_id", 128), address: text("address", 128) };
  if (kind === "freeze") {
    const reason = plain(value.reason, 300);
    if (!reason) throw new AuthError(422, "State the reason for the freeze (up to 300 characters). It is signed into the freeze record.");
    return { reason };
  }
  if (kind === "webhook") {
    const id = plain(value.subscription_id, 128);
    const url = plain(value.url, 2048);
    const kinds = value.kinds;
    if (!id || !/^[\x21-\x7e]+$/.test(id)) throw new AuthError(422, "Enter a subscription id of visible ASCII characters.");
    if (!url) throw new AuthError(422, "Enter the https endpoint URL.");
    if (!Array.isArray(kinds) || kinds.length > 32 || !kinds.every((k) => typeof k === "string" && /^[a-z_.]{1,64}$/.test(k)))
      throw new AuthError(422, "Choose event kinds, or none for every kind.");
    const after = value.after_sequence ?? 0;
    if (typeof after !== "number" || !Number.isSafeInteger(after) || after < 0) throw new AuthError(422, "Start after a sequence number of 0 or more.");
    return { subscription_id: id, url, kinds, after_sequence: after };
  }
  if (kind === "credential") {
    const credential_id = plain(value.credential_id, 64);
    if (!credential_id || !CREDENTIAL.test(credential_id)) throw new AuthError(422, "Use lowercase letters, digits, dots, dashes or underscores for the credential id.");
    const token_hash = value.token_hash;
    if (typeof token_hash !== "string" || !/^[0-9a-f]{64}$/.test(token_hash)) throw new AuthError(422, "Send the SHA-256 of the token generated in your browser, never the token.");
    const scopes = value.scopes;
    // Administer, recover and the user scopes stay with deployment credentials.
    if (!Array.isArray(scopes) || !scopes.length || !scopes.every((x) => typeof x === "string" && SCOPES.includes(x))) throw new AuthError(422, "Choose at least one scope.");
    const vaults = value.vaults;
    if (!Array.isArray(vaults) || !vaults.length || !vaults.every((v) => typeof v === "string" && VAULT.test(v))) throw new AuthError(422, "Choose at least one vault.");
    const expires = value.expires_at;
    const now = Math.floor(Date.now() / 1000);
    if (typeof expires !== "number" || !Number.isSafeInteger(expires) || expires <= now || expires > now + 366 * 86400) throw new AuthError(422, "Choose an expiry within the next year.");
    const reason = plain(value.reason, 300);
    if (!reason) throw new AuthError(422, "State why the credential is needed.");
    return { credential_id, token_hash, scopes, vaults, expires_at: expires, reason };
  }
  if (kind === "revoke") {
    const reason = plain(value.reason, 300);
    if (!reason) throw new AuthError(422, "State why the credential is revoked.");
    return { reason };
  }
  if (kind === "drill") {
    const note = plain(value.note, 300);
    const intent_id = plain(value.intent_id, 128);
    const lost = plain(value.lost_participant, 128);
    if (!intent_id || !lost) throw new AuthError(422, "Choose the test transfer and the halted signer.");
    if (!note) throw new AuthError(422, "Say what the drill tested.");
    return { failure_class: "one_permitted_signer_loss", intent_id, lost_participant: lost, note };
  }
  if (kind === "destination")
    return { network_id: text("network_id", 128), address: text("address", 128), display_name: text("display_name", 64), verification_evidence: text("verification_evidence", 300) };
  if (kind === "asset") {
    const asset_id = text("asset_id", 128)!;
    if (!/^[a-z0-9][a-z0-9._-]{0,63}$/.test(asset_id)) throw new AuthError(422, "Use lowercase letters, digits, dots, dashes or underscores for the token id.");
    const body: Record<string, unknown> = { network_id: text("network_id", 128), address: text("address", 128), asset_id };
    const symbol = text("symbol", 32, true);
    if (symbol) body.symbol = symbol;
    return body;
  }
  // A policy bundle: forwarded as is; the custody API validates it fully
  // and administrators sign its hash.
  if (typeof value.policy_id !== "string" || !Array.isArray(value.rules)) throw new AuthError(422, "Send the whole policy bundle.");
  if (Array.isArray(value.administrative_signatures) && value.administrative_signatures.length) throw new AuthError(422, "A proposed policy carries no signatures.");
  return value;
}

function summaryOf(kind: Route["kind"], body: Record<string, unknown>, proposal: Record<string, unknown>): string {
  if (kind === "destination") {
    const d = (proposal.change as { destination?: { destination?: Record<string, unknown> } } | undefined)?.destination?.destination ?? body;
    return `Allow payments to ${d.display_name} at ${d.address_display} on ${d.network_id}`;
  }
  if (kind === "asset") {
    const change = proposal.change as { asset?: { asset?: { symbol?: string; network_id?: string } } } | undefined;
    const a = change?.asset?.asset;
    return `Enroll token ${a?.symbol ?? body.asset_id} on ${a?.network_id ?? body.network_id}`;
  }
  if (kind === "credential") return `Enroll API credential ${String(body.credential_id)} (${(body.scopes as string[]).join(", ")}) until ${new Date(Number(body.expires_at) * 1000).toISOString().slice(0, 16).replace("T", " ")} UTC`;
  if (kind === "revoke") {
    const change = proposal.change as { api_credential?: { change?: { credential_id?: string } } } | undefined;
    return `Revoke API credential ${change?.api_credential?.change?.credential_id ?? ""}`;
  }
  return `Activate policy epoch ${String(body.policy_epoch)}`;
}

/** The console change summary for a signer trust proposal: its epoch, direction and changed fields. */
function trustSummary(proposal: Record<string, unknown>): string {
  const epoch = (proposal.change as { signer_trust: { config?: { config_epoch?: unknown } } }).signer_trust.config?.config_epoch;
  const diff = proposal.diff as { direction?: unknown; entries?: { path?: unknown }[] } | undefined;
  const paths = (diff?.entries ?? []).map((e) => String(e.path ?? ""));
  return `Signer trust epoch ${String(epoch)} (${diff?.direction === "widening" ? "widens" : "narrows"}): ${paths.join(", ") || "no field changes"}`;
}

async function upstream(origin: string, bearer: string, path: string, method: string, body?: unknown) {
  const response = await fetch(`${origin}${path}`, {
    method,
    headers: { Accept: "application/json", Authorization: `Bearer ${bearer}`, ...(body === undefined ? {} : { "Content-Type": "application/json" }) },
    body: body === undefined ? undefined : JSON.stringify(body),
    cache: "no-store",
    redirect: "manual",
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  const raw = await response.text();
  let value: unknown = null;
  try {
    value = raw.length <= 2 * 1024 * 1024 ? JSON.parse(raw) : null;
  } catch {
    value = null;
  }
  return { status: response.status, value };
}

function refusal(status: number, value: unknown, fallback: string): Response {
  const code = value && typeof value === "object" ? (value as { code?: unknown }).code : undefined;
  const known = typeof code === "string" && /^[A-Z0-9_]{1,64}$/.test(code) ? explain[code] : undefined;
  return fail(status >= 400 && status < 500 ? (status === 409 ? 409 : 422) : 502, known ? `${known} (${code})` : fallback);
}

function withDb<T>(env: Readonly<Record<string, string | undefined>>, fn: (db: DatabaseSync) => T): T {
  const db = openStore(env.OIC_CONSOLE_STATE_DIR!);
  try {
    return fn(db);
  } finally {
    db.close();
  }
}

/**
 * Serve one custody admin route for the signed-in admin. The caller already
 * checked the console origin boundary.
 */
export async function handleCustodyAdmin(request: Request, path: string, env: Readonly<Record<string, string | undefined>>): Promise<Response> {
  const r = route(path, request.method);
  if (!r) return fail(404, "Custody route or action is not available.");
  const config = custodyConfig(env);
  const webhooks = r.kind === "webhooks" || r.kind === "webhook";
  const admin = webhooks ? env.OIC_CONSOLE_CUSTODY_AUDIT_TOKEN : env.OIC_CONSOLE_CUSTODY_ADMIN_TOKEN;
  if (!config || !env.OIC_CONSOLE_STATE_DIR) return fail(503, "The local custody connection is not configured.");
  if (!admin || !BEARER.test(admin))
    return fail(
      503,
      webhooks
        ? "Webhook subscriptions need OIC_CONSOLE_CUSTODY_AUDIT_TOKEN, a custody credential with audit on every vault (the stack's auditor.json)."
        : "Governance actions need OIC_CONSOLE_CUSTODY_ADMIN_TOKEN, a custody credential with administer and recover on every vault (the stack's administrator.json).",
    );
  let principal: Principal;
  try {
    principal = withDb(env, (db) => {
      const p = authenticate(db, request);
      requireCapability(p, r.capability);
      // The credential inventory spans every vault, so it needs all-vault access too.
      if (r.kind !== "read" && r.kind !== "webhooks" && !p.vaults.includes("*")) throw new AuthError(403, "Custody configuration covers every vault; it needs an admin with access to all vaults.");
      if ((r.kind === "destination" || r.kind === "asset" || r.kind === "policy" || r.kind === "reopen" || r.kind === "draft" || r.kind === "lift-request" || r.kind === "credential" || r.kind === "revoke") && custodyVoters(db) < ADMIN_QUORUM)
        throw new AuthError(409, `This change needs ${ADMIN_QUORUM} active admins to approve it. Invite a second admin first.`);
      if ((r.kind === "sign" || r.kind === "activate") && !custodyQuorumMet(db, r.id!))
        throw new AuthError(409, "The console admin quorum has not approved this proposal yet. Approve it at Team & access → Pending changes.");
      return p;
    });
  } catch (e) {
    if (e instanceof AuthError) return fail(e.status, e.message);
    return fail(500, "Console identity storage is unavailable.");
  }

  if (r.kind === "webhooks") {
    const got = await upstream(config.origin, admin, r.upstream, "GET").catch(() => null);
    if (!got) return fail(502, "The custody service is unavailable.");
    if (got.status !== 200) return refusal(got.status, got.value, "The custody service could not list webhook subscriptions.");
    return Array.isArray(got.value) ? Response.json(got.value, { headers }) : fail(502, "The custody service returned an unreadable webhook list.");
  }
  if (r.kind === "credentials") {
    const got = await upstream(config.origin, admin, r.upstream, "GET").catch(() => null);
    if (!got) return fail(502, "The custody service is unavailable.");
    if (got.status !== 200) return refusal(got.status, got.value, "The custody service could not list API credentials.");
    return Array.isArray(got.value) ? Response.json(got.value, { headers }) : fail(502, "The custody service returned an unreadable credential inventory.");
  }
  if (r.kind === "admin-people") {
    const [status, waiting] = await Promise.all([upstream(config.origin, admin, r.upstream, "GET"), upstream(config.origin, admin, "/local/v1/admin-changes", "GET")]).catch(() => []);
    if (!status || !waiting) return fail(502, "The custody service is unavailable.");
    if (status.status !== 200 || waiting.status !== 200) return refusal(status.status !== 200 ? status.status : waiting.status, status.value, "The custody service could not list its administrators.");
    const { server_signs, admin_quorum, admin_keys } = status.value as { server_signs: boolean; admin_quorum: number; admin_keys: [string, unknown][] };
    const changes = waiting.value as { proposal_id: string; signatures: { credential_id: string }[] }[];
    return Response.json(
      { server_signs, admin_quorum, admins: admin_keys.map(([id]) => id), waiting: changes.map((c) => ({ proposal_id: c.proposal_id, signed_by: c.signatures.map((x) => x.credential_id) })) },
      { headers },
    );
  }
  if (r.kind === "take-over") {
    const approved = withDb(env, (db) => {
      const people = approvedAdminPeople(db, r.id!);
      if (people) audit(db, principal.username, "admin_people.start", r.id!, people.map((p) => p.credential_id).join(","));
      return people;
    });
    if (!approved) return fail(409, "The admins have not approved this hand-over yet.");
    const got = await upstream(config.origin, admin, r.upstream, "POST", { people: approved.map((p) => [p.credential_id, p.verifying_key]) }).catch(() => null);
    if (!got) return fail(502, "The custody service did not confirm the hand-over. Start it again: repeating this is harmless.");
    if (got.status !== 200) return refusal(got.status, got.value, "The custody service refused the hand-over.");
    return Response.json({ waiting: (got.value as unknown[]).length }, { headers });
  }
  if (r.kind === "approval-key") return enrollApprovalKey(principal, r, config.origin, admin, env);
  if (r.kind === "draft") return proposeDraft(principal, r, config.origin, admin, env);
  if (r.kind === "lift-request" || r.kind === "lift") return liftFreeze(principal, r, config.origin, admin, env);

  if (r.kind === "read") {
    const got = await upstream(config.origin, admin, r.upstream, "GET").catch(() => null);
    if (!got) return fail(502, "The custody service is unavailable.");
    if (got.status !== 200) return refusal(got.status, got.value, "The custody service could not return this proposal.");
    // Custody checks this read against the admin bearer, which spans every
    // vault, so apply the signed-in admin's scope as custody would: a wallet
    // proposal governs its vault, every other change the whole institution
    // (a recovery ceremony's vaults are not in the proposal, so it is too).
    const vault = (got.value as { change?: { wallet?: { wallet?: { vault_id?: unknown } } } } | null)?.change?.wallet?.wallet?.vault_id;
    if (!principal.vaults.includes("*") && !(typeof vault === "string" && principal.vaults.includes(vault)))
      return fail(403, "This proposal governs vaults outside your access.");
    return Response.json(got.value, { headers });
  }

  let body: Record<string, unknown> | undefined;
  if (r.kind !== "sign" && r.kind !== "activate" && r.kind !== "reopen") {
    try {
      const text = await request.text();
      if (text.length > MAX_BODY) return fail(413, "Request exceeds 256 KiB.");
      const value: unknown = JSON.parse(text);
      if (!value || typeof value !== "object" || Array.isArray(value)) return fail(400, "A JSON object is required.");
      body = upstreamBody(r.kind, value as Record<string, unknown>);
    } catch (e) {
      return fail(e instanceof AuthError ? e.status : 400, e instanceof AuthError ? e.message : "The request body could not be read as JSON.");
    }
  }
  if (r.kind === "destination") {
    const built = await destinationRecord(body!, config.origin, admin);
    if (built instanceof Response) return built;
    body = built;
  }
  try {
    withDb(env, (db) =>
      audit(
        db,
        principal.username,
        r.kind === "freeze" ? (r.scope === "global" ? "freeze.halt" : "freeze.vault") : `custody.${r.kind}`,
        r.id ?? r.scope ?? String(body?.destination_id ?? body?.asset_id ?? body?.address ?? body?.policy_epoch ?? body?.subscription_id ?? body?.credential_id ?? body?.intent_id ?? ""),
        r.kind === "freeze" ? `sent to the custody service: ${String(body?.reason)}` : "sent to the custody service",
      ),
    );
  } catch {
    return fail(500, "Console audit storage is unavailable. Nothing was sent.");
  }

  if (r.kind === "sign") {
    // People sign on the approver page; report where the change stands.
    if (await peopleSign(config.origin, admin)) {
      const got = await upstream(config.origin, admin, `/v1/configuration-proposals/${r.id}`, "GET").catch(() => null);
      return got?.status === 200 ? Response.json(got.value, { headers }) : fail(502, "The custody service could not return this proposal.");
    }
    const signers = adminSigners(env);
    let last: unknown = null;
    for (const credential_id of signers) {
      const got = await upstream(config.origin, admin, r.upstream, "POST", { credential_id }).catch(() => null);
      if (!got) return fail(502, "The custody service did not confirm a signature. Sign again: repeating a signature is harmless.");
      if (got.status !== 200) return refusal(got.status, got.value, "A custody admin signature was not recorded. Sign again.");
      last = got.value;
    }
    withDb(env, (db) => audit(db, principal.username, "custody.signed", r.id!, `${signers.length} admin signatures`));
    return (await signersAccept(last, principal, config.origin, admin, env)) ?? Response.json(last, { headers });
  }

  if (r.kind === "reopen") {
    // The custody service keeps an asset or policy proposal pending after
    // the console change for it expired or was rejected, and refuses a new
    // proposal for the same token. Open a fresh console quorum for it.
    const got = await upstream(config.origin, admin, r.upstream, "GET").catch(() => null);
    if (!got) return fail(502, "The custody service is unavailable.");
    if (got.status !== 200) return refusal(got.status, got.value, "The custody service could not return this proposal.");
    const proposal = (got.value ?? {}) as Record<string, unknown>;
    if (proposal.state !== "pending_approvals")
      return fail(409, "Only a custody proposal still waiting for admin signatures can be opened for approval again.");
    const change = proposal.change as { approval_credential?: { change: { credential_id: unknown; credential: unknown } }; asset?: unknown; destination?: unknown; policy?: { bundle?: { policy_epoch?: unknown } }; api_credential?: { change: Record<string, unknown> }; signer_trust?: { config?: { config_epoch?: unknown } } } | undefined;
    // Enrolling an approval key has its own console change (approval-keys.ts);
    // only retiring one, for an offboarded person, is approved here.
    const retired = change?.approval_credential?.change;
    if (!change?.asset && !change?.destination && !change?.policy && !change?.api_credential && !change?.signer_trust && !(retired && !retired.credential))
      return fail(409, "Only address, token, policy, API credential, signer trust and approval key retirement proposals are approved in the console.");
    const summary = retired
      ? `Retire approval key ${String(retired.credential_id)}`
      : change.signer_trust
      ? trustSummary(proposal)
      : change.destination
      ? summaryOf("destination", {}, proposal)
      : change.asset
      ? summaryOf("asset", {}, proposal)
      : change.api_credential
        ? change.api_credential.change.revoke
          ? summaryOf("revoke", {}, proposal)
          : summaryOf("credential", change.api_credential.change, proposal)
        : summaryOf("policy", { policy_epoch: change.policy?.bundle?.policy_epoch }, proposal);
    try {
      const opened = withDb(env, (db) => proposeCustodyChange(db, principal, r.id!, summary));
      return Response.json({ proposal, change: opened }, { headers });
    } catch (e) {
      return fail(e instanceof AuthError ? e.status : 500, e instanceof AuthError ? e.message : "The console could not record the admin change.");
    }
  }

  if (r.kind === "activate") {
    // Only a scheduled change whose delay has passed activates; the custody
    // service answers a refusal with the time it becomes due.
    const got = await upstream(config.origin, admin, r.upstream, "POST").catch(() => null);
    if (!got) return fail(502, "The custody service did not confirm activation. Activate again: repeating it is harmless.");
    const code = got.value && typeof got.value === "object" ? (got.value as { code?: unknown }).code : undefined;
    if (code === "POLICY_DENIED") return fail(409, "Not due yet: the change's widening delay has not passed. Activate again after the time shown.");
    if (got.status !== 200) return refusal(got.status, got.value, "The custody change could not be activated.");
    // A 200 returns the proposal in its final state: a newer policy that
    // activated first leaves this one rejected, not in force.
    const state = got.value && typeof got.value === "object" ? (got.value as { state?: unknown }).state : undefined;
    const rejected = state && typeof state === "object" && "rejected" in state ? (state as { rejected: { reason?: unknown } }).rejected : null;
    if (rejected) {
      const reason = String(rejected.reason ?? "no reason given").slice(0, 300);
      withDb(env, (db) => audit(db, principal.username, "custody.activation_rejected", r.id!, reason));
      return fail(409, `The custody service rejected this change instead of activating it: ${reason}. Propose it again if it is still needed.`);
    }
    if (!(state && typeof state === "object" && "active" in state))
      return fail(502, "The custody service did not report the change in force. Open it under Custody changes to finish and activate again.");
    withDb(env, (db) => audit(db, principal.username, "custody.activated", r.id!, "scheduled change in force"));
    return (await signersAccept(got.value, principal, config.origin, admin, env)) ?? Response.json(got.value, { headers });
  }

  if (r.kind === "freeze") {
    const got = await upstream(config.origin, admin, r.upstream, "POST", body).catch(() => null);
    if (!got) return fail(502, "The custody service did not confirm the freeze. Read the freezes in force before freezing again.");
    if (got.status !== 200) return refusal(got.status, got.value, "The custody service refused the freeze.");
    const receipt = got.value as { commit_sequence?: unknown };
    withDb(env, (db) => audit(db, principal.username, "freeze.committed", r.scope!, `commit ${String(receipt.commit_sequence)}`));
    return Response.json(got.value, { headers });
  }

  const got = await upstream(config.origin, admin, r.upstream, "POST", body).catch(() => null);
  if (!got) return fail(502, r.kind === "lookup" ? "The custody service is unavailable." : r.kind === "drill" ? "The custody service did not confirm the drill. Reload the drills before recording again; recording again is harmless." : r.kind === "webhook" ? "The custody service did not confirm the subscription. Reload the list before subscribing again." : "The custody service did not confirm the proposal. Look for it at Team & access → Pending changes before proposing again.");
  if (r.kind === "drill" && got.status !== 200) {
    const code = got.value && typeof got.value === "object" ? (got.value as { code?: unknown }).code : undefined;
    if (code === "POLICY_DENIED")
      return fail(409, "The custody service could not confirm the drill: the transfer must be finalized on chain, and the named signer must have been halted by its domain before the transfer was released, not have signed it, and still be halted now. (POLICY_DENIED)");
  }
  if (got.status !== 200) return refusal(got.status, got.value, "The custody service refused the request.");
  if (r.kind === "lookup" || r.kind === "webhook" || r.kind === "drill") return Response.json(got.value, { headers });
  const proposal = got.value as Record<string, unknown>;
  const id = String(proposal.proposal_id ?? "");
  if (!PROPOSAL.test(id)) return fail(502, "The custody service returned an unreadable proposal.");
  if (await peopleSign(config.origin, admin)) return Response.json({ proposal, change: null }, { status: 201, headers });
  try {
    const change = withDb(env, (db) => proposeCustodyChange(db, principal, id, summaryOf(r.kind, body!, proposal)));
    return Response.json({ proposal, change }, { status: 201, headers });
  } catch (e) {
    return fail(e instanceof AuthError ? e.status : 500, e instanceof AuthError ? e.message : "The console could not record the admin change.");
  }
}

const adminSigners = (env: Readonly<Record<string, string | undefined>>) =>
  (env.OIC_CONSOLE_CUSTODY_ADMIN_SIGNERS ?? "local-admin-1,local-admin-2").split(",").map((s) => s.trim()).filter(Boolean);

/**
 * Whether people hold the administrator keys (`/local/v1/admin-people`).
 * Their signatures on the approver page are then the quorum, so the console
 * opens no vote of its own. A custody service without that route signs
 * itself, and refuses to once people hold the keys.
 */
async function peopleSign(origin: string, admin: string): Promise<boolean> {
  const got = await upstream(origin, admin, "/local/v1/admin-people", "GET").catch(() => null);
  return got?.status === 200 && (got.value as { server_signs?: unknown } | null)?.server_signs === false;
}

/** The full record for a new address, or the refusal to show. */
async function destinationRecord(body: Record<string, unknown>, origin: string, admin: string): Promise<Record<string, unknown> | Response> {
  const got = await upstream(origin, admin, "/local/v1/catalog", "GET").catch(() => null);
  if (!got || got.status !== 200) return fail(502, "The custody service did not return its networks. Nothing was sent.");
  const catalog = got.value as { profiles: { network_id: string; adapter_id: string }[]; destinations: { network_id: string; address_display: string; display_name: string }[] };
  const family = catalog.profiles.find((p) => p.network_id === body.network_id)?.adapter_id;
  if (family !== "solana" && family !== "evm") return fail(422, "Addresses on this network cannot be added here yet.");
  const address = addressBytes(family, String(body.address));
  if (!address) return fail(422, "That is not a valid address on this network. Copy it again from the recipient.");
  const known = catalog.destinations.find((d) => d.network_id === body.network_id && addressBytes(family, d.address_display) === address);
  if (known) return fail(409, `This address is already allowed as ${known.display_name}.`);
  const name = String(body.display_name);
  const slug = name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40);
  return {
    destination_id: `${slug || "address"}-${randomBytes(3).toString("hex")}`,
    version: 1,
    network_id: body.network_id,
    address,
    address_display: body.address,
    display_name: name,
    allowed_assets: [],
    verification_evidence: body.verification_evidence,
    activation_epoch: 1,
    administrative_signatures: [],
  };
}

/**
 * An approved address is payable only once the signers hold it too, which is
 * a second signed record (`/v1/material-enrollment/proposals`). The console
 * quorum already approved the address, so sign that record as well. Returns
 * null for any other change; repeating it after a failure is harmless.
 */
async function signersAccept(value: unknown, principal: Principal, origin: string, admin: string, env: Readonly<Record<string, string | undefined>>): Promise<Response | null> {
  const proposal = value as { state?: unknown; change?: { destination?: { destination?: { destination_id?: unknown } } } } | null;
  const id = proposal?.change?.destination?.destination?.destination_id;
  const active = proposal?.state && typeof proposal.state === "object" && "active" in proposal.state;
  if (typeof id !== "string" || !active) return null;
  const again = "The address is approved, but the signers have not accepted it yet. Finish it again: repeating this is harmless.";
  const signers = adminSigners(env);
  const asked = await upstream(origin, admin, "/v1/material-enrollment/proposals", "POST", { min_signatures: signers.length }).catch(() => null);
  if (!asked) return fail(502, again);
  if (asked.status !== 200) return refusal(asked.status, asked.value, again);
  const path = String((asked.value as { proposal_id?: unknown } | null)?.proposal_id ?? "");
  if (!PROPOSAL.test(path)) return fail(502, again);
  let last = asked.value;
  for (const credential_id of signers) {
    const signed = await upstream(origin, admin, `/local/v1/configuration-proposals/${path}/approve`, "POST", { credential_id }).catch(() => null);
    if (!signed) return fail(502, again);
    if (signed.status !== 200) return refusal(signed.status, signed.value, again);
    last = signed.value;
  }
  const state = (last as { state?: unknown } | null)?.state;
  if (!(state && typeof state === "object" && "active" in state)) return fail(409, again);
  withDb(env, (db) => audit(db, principal.username, "custody.destination_payable", id, "the signers accept this address"));
  return Response.json(value, { headers });
}

/**
 * `approval-keys/{change_id}/enroll`: once the console quorum approved a
 * person's key, have the custody admins sign it into the signers' trust and
 * then the authority. The custody service lists what is still to be signed,
 * in order, so repeating this continues where it stopped. Answers
 * `{ state: "active" }`, or `{ state: "scheduled", activates_at }` while a
 * widening delay runs.
 */
async function enrollApprovalKey(principal: Principal, r: Route, origin: string, admin: string, env: Readonly<Record<string, string | undefined>>): Promise<Response> {
  const unconfirmed = "The custody service did not confirm the key. Finish it again: repeating this is harmless.";
  let enrollment: ApproverEnrollment | null;
  try {
    enrollment = withDb(env, (db) => {
      const approved = approvedApprovalKey(db, r.id!);
      if (approved) audit(db, principal.username, "approval_key.enroll", approved.credential.credential_id, "sent to the custody service");
      return approved;
    });
  } catch {
    return fail(500, "Console audit storage is unavailable. Nothing was sent.");
  }
  if (!enrollment) return fail(409, "The admins have not approved this key yet.");
  const id = enrollment.credential.credential_id;
  // The signers' trust, then the authority, then a last look at the result.
  for (let step = 0; step < 3; step++) {
    const listed = await upstream(origin, admin, "/v1/approval-credentials", "GET").catch(() => null);
    if (!listed) return fail(502, unconfirmed);
    if (listed.status !== 200 || !Array.isArray(listed.value)) return refusal(listed.status, listed.value, "The custody service could not list approval keys.");
    if (listed.value.some((k) => (k as { credential_id?: unknown }).credential_id === id)) {
      withDb(env, (db) => audit(db, principal.username, "approval_key.enrolled", id, "can approve transfers"));
      return Response.json({ state: "active" }, { headers });
    }
    const got = await upstream(origin, admin, r.upstream, "POST", enrollment).catch(() => null);
    if (!got) return fail(502, unconfirmed);
    if (got.status !== 200) return refusal(got.status, got.value, "The custody service refused this key.");
    let proposal = (Array.isArray(got.value) ? got.value[0] : null) as { proposal_id?: unknown; state?: unknown } | null;
    const path = String(proposal?.proposal_id ?? "");
    if (!PROPOSAL.test(path)) return fail(502, "The custody service returned an unreadable proposal.");
    if (proposal!.state === "pending_approvals" && (await peopleSign(origin, admin))) return Response.json({ state: "signatures" }, { headers });
    if (proposal!.state === "pending_approvals")
      for (const credential_id of adminSigners(env)) {
        const signed = await upstream(origin, admin, `/local/v1/configuration-proposals/${path}/approve`, "POST", { credential_id }).catch(() => null);
        if (!signed) return fail(502, unconfirmed);
        if (signed.status !== 200) return refusal(signed.status, signed.value, "A custody admin signature was not recorded. Finish it again.");
        proposal = signed.value as typeof proposal;
      }
    const state = proposal!.state as { scheduled?: { activates_at?: unknown }; active?: unknown } | string;
    if (typeof state === "object" && state.scheduled) {
      const due = await upstream(origin, admin, `/v1/configuration-proposals/${path}/activate`, "POST").catch(() => null);
      if (!due) return fail(502, unconfirmed);
      if ((due.value as { code?: unknown } | null)?.code === "POLICY_DENIED")
        return Response.json({ state: "scheduled", activates_at: state.scheduled.activates_at }, { headers });
      if (due.status !== 200) return refusal(due.status, due.value, "The key could not be put in force.");
    } else if (typeof state !== "object" || !state.active) return fail(409, "The custody service recorded the signatures but the key is not in force yet. Finish it again.");
  }
  return fail(502, unconfirmed);
}

/** Read the freeze in force for `scope` (`global` or a vault id), or null. */
async function currentFreeze(origin: string, bearer: string, scope: string): Promise<FreezeView | null> {
  const got = await upstream(origin, bearer, "/v1/freezes", "GET");
  if (got.status !== 200 || !Array.isArray(got.value)) throw new Error("freezes unreadable");
  return (got.value as FreezeView[]).find((f) => freezeScopeKey(f.scope) === scope) ?? null;
}

/**
 * `freezes/{scope}/lift-request` opens the console admin quorum to lift the
 * freeze in force now; `freezes/{scope}/lift` lifts it once that quorum
 * approved exactly this freeze (same commit point), by having the custody
 * admin quorum sign its UnfreezeProposal through the local route.
 */
async function liftFreeze(principal: Principal, r: Route, origin: string, admin: string, env: Readonly<Record<string, string | undefined>>): Promise<Response> {
  const scope = r.scope!;
  let freeze: FreezeView | null;
  try {
    freeze = await currentFreeze(origin, admin, scope);
  } catch {
    return fail(502, "The custody service did not list the freezes in force. Nothing was sent.");
  }
  if (!freeze) return fail(409, scope === "global" ? "No global halt is in force." : `Vault ${scope} is not frozen.`);
  const what = scope === "global" ? "the global halt" : `the freeze of vault ${scope}`;
  if (r.kind === "lift-request") {
    if (await peopleSign(origin, admin)) {
      const path = scope === "global" ? "/local/v1/halt/lift" : `/local/v1/vaults/${encodeURIComponent(scope)}/unfreeze`;
      const got = await upstream(origin, admin, path, "POST", { at_commit_sequence: freeze.at_commit_sequence }).catch(() => null);
      if (!got) return fail(502, "The custody service did not confirm the request. Asking again is harmless.");
      if (got.status !== 200) return refusal(got.status, got.value, "The custody service refused the request.");
      withDb(env, (db) => audit(db, principal.username, "freeze.lift_request", scope, `commit ${freeze.at_commit_sequence}; waits for Admin keys`));
      return Response.json({ freeze, change: null }, { status: 201, headers });
    }
    try {
      const change = withDb(env, (db) =>
        proposeUnfreezeChange(db, principal, scope, freeze.at_commit_sequence, `Lift ${what} (commit ${freeze.at_commit_sequence}: ${freeze.reason})`),
      );
      return Response.json({ freeze, change }, { status: 201, headers });
    } catch (e) {
      return fail(e instanceof AuthError ? e.status : 500, e instanceof AuthError ? e.message : "The console could not record the admin change.");
    }
  }
  try {
    const met = withDb(env, (db) => {
      const ok = unfreezeQuorumMet(db, scope, freeze.at_commit_sequence);
      if (ok) audit(db, principal.username, "freeze.lift", scope, `commit ${freeze.at_commit_sequence} sent to the custody service`);
      return ok;
    });
    if (!met)
      return fail(409, `The console admin quorum has not approved lifting ${what} committed at ${freeze.at_commit_sequence}. Request the lift and have another admin approve it.`);
  } catch {
    return fail(500, "Console audit storage is unavailable. Nothing was sent.");
  }
  // The helper signs only the freeze these approvals name, never whichever is current.
  const got = await upstream(origin, admin, r.upstream, "POST", { at_commit_sequence: freeze.at_commit_sequence }).catch(() => null);
  if (!got) return fail(502, "The custody service did not confirm the lift. Read the freezes in force before lifting again.");
  if (got.status !== 200) return refusal(got.status, got.value, "The custody service refused to lift the freeze.");
  // People hold the keys since this lift was approved: it waits for them.
  if (typeof got.value !== "number") return Response.json({ lifted: null, commit_sequence: null }, { headers });
  withDb(env, (db) => audit(db, principal.username, "freeze.lifted", scope, `authority commit ${String(got.value)}`));
  return Response.json({ lifted: scope, commit_sequence: got.value }, { headers });
}

/**
 * `policy-drafts/{id}/propose`: send a saved draft to the custody service as
 * the next policy epoch and open the console admin quorum for it. Refuses a
 * draft whose base epoch is no longer the active one (stale base), and one
 * that no longer validates against the catalog. Records the proposal id on
 * the draft, which then can no longer be edited.
 */
async function proposeDraft(principal: Principal, r: Route, origin: string, admin: string, env: Readonly<Record<string, string | undefined>>): Promise<Response> {
  const saved = withDb(env, (db) => getRecord<PolicyDraft>(db, "policy-draft", r.id!));
  if (!saved) return fail(422, "No such draft.");
  if (saved.value.status !== "draft") return fail(409, saved.value.status === "proposed" ? "This draft was already proposed." : "This draft was withdrawn.");
  const catalog = await upstream(origin, admin, "/local/v1/catalog", "GET").catch(() => null);
  if (!catalog || catalog.status !== 200) return fail(502, "The custody service did not return the active policy. Nothing was sent.");
  const c = catalog.value as { policy: ActivePolicy; vaults: { vault_id: string }[]; assets: { asset_id: string }[]; destinations: { destination_id: string }[] };
  const active = c.policy;
  if (active.policy_epoch !== saved.value.base_policy_epoch)
    return fail(409, `Stale base: this draft started from policy epoch ${saved.value.base_policy_epoch}, and epoch ${active.policy_epoch} is active now. Start a new draft from the active policy.`);
  const errors = validateDraft(saved.value.content, {
    vaults: c.vaults.map((v) => v.vault_id),
    assets: c.assets.map((a) => a.asset_id),
    destinations: [...new Set(c.destinations.map((d) => d.destination_id))],
  });
  if (errors.length) return fail(422, errors.join(" "));
  const people = await peopleSign(origin, admin);
  const bundle = { ...active, ...saved.value.content, policy_epoch: active.policy_epoch + 1, administrative_signatures: [] };
  try {
    withDb(env, (db) => audit(db, principal.username, "policy.draft_propose", r.id!, `epoch ${bundle.policy_epoch} sent to the custody service`));
  } catch {
    return fail(500, "Console audit storage is unavailable. Nothing was sent.");
  }
  const got = await upstream(origin, admin, r.upstream, "POST", bundle).catch(() => null);
  if (!got) return fail(502, "The custody service did not confirm the proposal. Look for it at Team & access → Pending changes before proposing again.");
  if (got.status !== 200) return refusal(got.status, got.value, "The custody service refused the proposal.");
  const proposal = got.value as Record<string, unknown>;
  const id = String(proposal.proposal_id ?? "");
  if (!PROPOSAL.test(id)) return fail(502, "The custody service returned an unreadable proposal.");
  try {
    const change = withDb(env, (db) => {
      const opened = people ? null : proposeCustodyChange(db, principal, id, `Activate policy epoch ${bundle.policy_epoch} from draft "${saved.value.title}"`);
      const draft: PolicyDraft = { ...saved.value, status: "proposed", proposal_id: id, updated_by: principal.user_id, updated_at: Math.floor(Date.now() / 1000) };
      if (putRecord(db, "policy-draft", draft.draft_id, draft, saved.revision) === null)
        throw new AuthError(409, "The draft changed while it was proposed. The custody proposal is open; find it at Team & access → Pending changes.");
      return opened;
    });
    return Response.json({ proposal, change }, { status: 201, headers });
  } catch (e) {
    return fail(e instanceof AuthError ? e.status : 500, e instanceof AuthError ? e.message : "The console could not record the admin change.");
  }
}
