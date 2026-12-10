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
import { AuthError, audit, authenticate, requireCapability, type Principal } from "./auth";
import type { Capability } from "./roles";
import { ADMIN_QUORUM, custodyQuorumMet, custodyVoters, proposeCustodyChange } from "./admin-changes";
import { custodyConfig } from "./custody-server";
import { openStore } from "./store";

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
};

type Route = { method: "GET" | "POST"; capability: Capability; upstream: string; kind: "lookup" | "asset" | "policy" | "read" | "sign" | "activate" | "reopen"; id?: string };

function route(path: string, method: string): Route | null {
  if (method === "POST" && path === "assets/lookup") return { method, capability: "config.request", upstream: "/v1/assets/lookup", kind: "lookup" };
  if (method === "POST" && path === "assets/proposals") return { method, capability: "config.request", upstream: "/v1/assets/proposals", kind: "asset" };
  if (method === "POST" && path === "policies/proposals") return { method, capability: "config.request", upstream: "/v1/policies/proposals", kind: "policy" };
  const [resource, id, action] = path.split("/");
  if (resource !== "configuration-proposals" || !id || !PROPOSAL.test(id)) return null;
  if (method === "GET" && action === undefined) return { method, capability: "admin.read", upstream: `/v1/configuration-proposals/${id}`, kind: "read", id };
  if (method === "POST" && action === "sign") return { method, capability: "people.manage", upstream: `/local/v1/configuration-proposals/${id}/approve`, kind: "sign", id };
  if (method === "POST" && action === "reopen") return { method, capability: "config.request", upstream: `/v1/configuration-proposals/${id}`, kind: "reopen", id };
  if (method === "POST" && action === "activate") return { method, capability: "people.manage", upstream: `/v1/configuration-proposals/${id}/activate`, kind: "activate", id };
  return null;
}

/** Whether `path` is one of these admin routes (`custody-server.ts` hands them here). */
export function isCustodyAdminPath(path: string): boolean {
  return /^(assets\/lookup|assets\/proposals|policies\/proposals|configuration-proposals\/[^/]+(\/sign|\/activate|\/reopen)?)$/.test(path);
}

/** Rebuild the upstream body from the fields each route allows. */
function upstreamBody(kind: Route["kind"], value: Record<string, unknown>): Record<string, unknown> {
  const text = (key: string, max: number, optional = false) => {
    const v = value[key];
    if (optional && (v === undefined || v === null || v === "")) return undefined;
    if (typeof v !== "string" || !v.trim() || v.length > max || /[\u0000-\u001f\u007f]/.test(v)) throw new AuthError(422, `Enter ${key.replace("_", " ")}.`);
    return v.trim();
  };
  if (kind === "lookup") return { network_id: text("network_id", 128), address: text("address", 128) };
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
  if (kind === "asset") {
    const change = proposal.change as { asset?: { asset?: { symbol?: string; network_id?: string } } } | undefined;
    const a = change?.asset?.asset;
    return `Enroll token ${a?.symbol ?? body.asset_id} on ${a?.network_id ?? body.network_id}`;
  }
  return `Activate policy epoch ${String(body.policy_epoch)}`;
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
  const admin = env.OIC_CONSOLE_CUSTODY_ADMIN_TOKEN;
  if (!config || !env.OIC_CONSOLE_STATE_DIR) return fail(503, "The local custody connection is not configured.");
  if (!admin || !BEARER.test(admin))
    return fail(503, "Token and policy proposals need OIC_CONSOLE_CUSTODY_ADMIN_TOKEN, a custody credential with administer on every vault.");
  let principal: Principal;
  try {
    principal = withDb(env, (db) => {
      const p = authenticate(db, request);
      requireCapability(p, r.capability);
      if (r.kind !== "read" && !p.vaults.includes("*")) throw new AuthError(403, "Custody configuration covers every vault; it needs an admin with access to all vaults.");
      if ((r.kind === "asset" || r.kind === "policy" || r.kind === "reopen") && custodyVoters(db) < ADMIN_QUORUM)
        throw new AuthError(409, `Token and policy changes need ${ADMIN_QUORUM} active admins to approve them. Invite a second admin first.`);
      if ((r.kind === "sign" || r.kind === "activate") && !custodyQuorumMet(db, r.id!))
        throw new AuthError(409, "The console admin quorum has not approved this proposal yet. Approve it at Team & access → Pending changes.");
      return p;
    });
  } catch (e) {
    if (e instanceof AuthError) return fail(e.status, e.message);
    return fail(500, "Console identity storage is unavailable.");
  }

  if (r.kind === "read") {
    const got = await upstream(config.origin, admin, r.upstream, "GET").catch(() => null);
    if (!got) return fail(502, "The custody service is unavailable.");
    return got.status === 200 ? Response.json(got.value, { headers }) : refusal(got.status, got.value, "The custody service could not return this proposal.");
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
  try {
    withDb(env, (db) => audit(db, principal.username, `custody.${r.kind}`, r.id ?? String(body?.asset_id ?? body?.address ?? body?.policy_epoch ?? ""), "sent to the custody service"));
  } catch {
    return fail(500, "Console audit storage is unavailable. Nothing was sent.");
  }

  if (r.kind === "sign") {
    const signers = (env.OIC_CONSOLE_CUSTODY_ADMIN_SIGNERS ?? "local-admin-1,local-admin-2").split(",").map((s) => s.trim()).filter(Boolean);
    let last: unknown = null;
    for (const credential_id of signers) {
      const got = await upstream(config.origin, admin, r.upstream, "POST", { credential_id }).catch(() => null);
      if (!got) return fail(502, "The custody service did not confirm a signature. Sign again: repeating a signature is harmless.");
      if (got.status !== 200) return refusal(got.status, got.value, "A custody admin signature was not recorded. Sign again.");
      last = got.value;
    }
    withDb(env, (db) => audit(db, principal.username, "custody.signed", r.id!, `${signers.length} admin signatures`));
    return Response.json(last, { headers });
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
    const change = proposal.change as { asset?: unknown; policy?: { bundle?: { policy_epoch?: unknown } } } | undefined;
    if (!change?.asset && !change?.policy) return fail(409, "Only token and policy proposals are approved in the console.");
    const summary = change.asset
      ? summaryOf("asset", {}, proposal)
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
    if (code === "POLICY_DENIED") return fail(409, "Not due yet: the policy's widening delay has not passed. Activate again after the time shown.");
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
    return Response.json(got.value, { headers });
  }

  const got = await upstream(config.origin, admin, r.upstream, "POST", body).catch(() => null);
  if (!got) return fail(502, r.kind === "lookup" ? "The custody service is unavailable." : "The custody service did not confirm the proposal. Look for it at Team & access → Pending changes before proposing again.");
  if (got.status !== 200) return refusal(got.status, got.value, "The custody service refused the request.");
  if (r.kind === "lookup") return Response.json(got.value, { headers });
  const proposal = got.value as Record<string, unknown>;
  const id = String(proposal.proposal_id ?? "");
  if (!PROPOSAL.test(id)) return fail(502, "The custody service returned an unreadable proposal.");
  try {
    const change = withDb(env, (db) => proposeCustodyChange(db, principal, id, summaryOf(r.kind, body!, proposal)));
    return Response.json({ proposal, change }, { status: 201, headers });
  } catch (e) {
    return fail(e instanceof AuthError ? e.status : 500, e instanceof AuthError ? e.message : "The console could not record the admin change.");
  }
}
