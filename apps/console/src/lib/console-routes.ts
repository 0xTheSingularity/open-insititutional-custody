/**
 * Console-owned routes under `/console-api/v1/`: sign-in, people & access,
 * console audit, per-scope freshness, case owners, policy drafts and
 * migration manifests.
 *
 * `server.ts` calls {@link handleConsoleRoute} after the origin/CSRF check
 * for any path {@link isConsoleRoute} accepts. Every route except the
 * `session*` ones needs a signed-in person (`auth.ts`) and the capability
 * named beside it below. Writes take `base_revision` and answer 409 when
 * another request changed the record first. Routes that judge custody facts
 * (policy drafts, migration targets and receipts) read the custody API with
 * the read bearer (`custody-server.ts`) and fail with 503 when it is not
 * configured; they never invent the facts. Tests: `tests/auth.test.ts`,
 * `tests/console-routes.test.ts`.
 *
 * | Method and path | Capability |
 * |---|---|
 * | GET session; POST session/{bootstrap,login,enroll,logout} | none |
 * | POST session/sso (only with company sign-in, `sso.ts`, which refuses the others) | verified Access token |
 * | GET people/directory (active names and roles only) | funds.read |
 * | POST session/passkey/{options,login,enroll-options,enroll} | none (passkey sign-in and invitation) |
 * | POST passkeys/options, POST passkeys (add your own passkey) | signed in |
 * | GET admin-keys, POST admin-keys/options, POST admin-keys (your own), POST admin-people (open the vote) | Admin; reading needs `admin.read` |
 * | GET approval-keys (your own), POST approval-keys/options, POST approval-keys | signed in; adding needs the Approver role |
 * | GET people, GET audit, GET audit/export?format=json\|csv, GET admin-changes | admin.read |
 * | POST people, PUT people/{id}, POST people/{id}/{revoke-sessions,disable} | people.manage |
 * | POST admin-changes, POST admin-changes/{id}/{challenge,approve,reject} | people.manage; approve needs a passkey step-up and another admin |
 * | POST super-wallet/{root}/step-up/{escrow-withdraw,network-delegation} (challenge for the bridge's permanent writes) | superwallet.manage and every vault |
 * | GET settings (`mainnet_enabled`) | funds.read |
 * | GET freshness / PUT freshness | funds.read / freshness.configure |
 * | GET cases / PUT cases/{ref} | funds.read / case.assign |
 * | GET policy-drafts / POST, PUT, POST …/withdraw | admin.read / config.request |
 * | GET migrations / POST, PUT rows, POST rows/{row}/{instruct,source-ack,receipt} | funds.read / migration.manage |
 * | POST migrations/{id}/approve | migration.approve, not the manifest owner |
 */
import { randomBytes } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import {
  addPasskey,
  addPasskeyOptions,
  AuthError,
  audit,
  auditLog,
  exportAudit,
  passkeyEnroll,
  passkeyEnrollOptions,
  passkeyLogin,
  passkeyLoginOptions,
  stepUpOptions,
  authenticate,
  bootstrapAdministrator,
  enroll,
  invite,
  listPeople,
  login,
  ssoLogin,
  logout,
  needsBootstrap,
  offboardLogin,
  requireCapability,
  sessionCookie,
  updatePerson,
  vaultAllowed,
  type Principal,
} from "./auth";
import {
  approveAdminChange,
  listAdminChanges,
  proposeAdminPeople,
  listOwnApprovalKeys,
  mainnetEnabled,
  proposeAdminChange,
  rejectAdminChange,
} from "./admin-changes";
import { adminKeyOptions, adminKeys, approvalKeyOptions, requestApprovalKey, saveAdminKey } from "./approval-keys";
import { custodyConfig, readCustody } from "./custody-server";
import { passkeyCounts } from "./passkeys";
import { ssoConfig, ssoIdentity } from "./sso";
import { canManageSuperWallet } from "./super-wallet";
import { stepUpAction } from "./super-wallet-server";
import { readCatalog, type LocalCatalog } from "./custody-model";
import {
  defaultFreshness,
  validateFreshness,
  type FreshnessPolicy,
} from "./freshness";
import {
  gapReport,
  receiptProblems,
  type Manifest,
  type ManifestRow,
} from "./migration";
import { readExport, receiveTargets } from "./operations-model";
import {
  contentOf,
  validateDraft,
  type ActivePolicy,
  type PolicyContent,
} from "./policy";
import { getRecord, listRecords, openStore, putRecord } from "./store";
import type { Setup } from "./contracts";

/**
 * A route outcome; `cookie` sets or clears the session cookie, and
 * `download` answers with that file instead of JSON (audit export).
 */
export type RouteResult = {
  status: number;
  body: unknown;
  cookie?: string;
  download?: { text: string; content_type: string; filename: string };
};

const ROUTES: [string, RegExp][] = [
  ["GET", /^session$/],
  ["POST", /^session\/(bootstrap|login|enroll|logout|sso)$/],
  ["POST", /^session\/passkey\/(options|login|enroll-options|enroll)$/],
  ["GET", /^(people|people\/directory|audit|audit\/export|freshness|cases|policy-drafts|migrations|admin-changes|settings|passkeys|approval-keys|admin-keys)$/],
  ["POST", /^(people|policy-drafts|migrations|admin-changes|passkeys|passkeys\/options|approval-keys|approval-keys\/options|admin-keys|admin-keys\/options|admin-people)$/],
  ["POST", /^admin-changes\/chg-[0-9a-f]{12}\/(challenge|approve|reject)$/],
  ["POST", /^super-wallet\/[0-9a-f]{64}\/step-up\/(escrow-withdraw|network-delegation)$/],
  ["PUT", /^people\/[A-Za-z0-9-]{1,64}$/],
  ["POST", /^people\/[A-Za-z0-9-]{1,64}\/(revoke-sessions|disable)$/],
  ["PUT", /^freshness$/],
  // Browsers send the ref URL-encoded (`operation%3A…`); the handler decodes it.
  ["PUT", /^cases\/(case|operation|index)(:|%3[Aa])[\x21-\x7e]{1,170}$/],
  ["PUT", /^policy-drafts\/[a-z0-9-]{1,64}$/],
  ["POST", /^policy-drafts\/[a-z0-9-]{1,64}\/withdraw$/],
  ["PUT", /^migrations\/[a-z0-9-]{1,64}\/rows\/[0-9]{1,4}$/],
  ["POST", /^migrations\/[a-z0-9-]{1,64}\/rows\/[0-9]{1,4}\/(instruct|source-ack|receipt)$/],
  ["POST", /^migrations\/[a-z0-9-]{1,64}\/approve$/],
];

/** Whether `method path` is one of this module's routes. */
export function isConsoleRoute(method: string, path: string): boolean {
  return ROUTES.some(([m, pattern]) => m === method && pattern.test(path));
}

class RouteError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}
const now = () => Math.floor(Date.now() / 1000);
const id = (prefix: string) => `${prefix}-${randomBytes(6).toString("hex")}`;

function revision(body: Record<string, unknown>): number {
  const r = body.base_revision;
  if (!Number.isSafeInteger(r) || (r as number) < 0)
    throw new RouteError(422, "base_revision must be a nonnegative integer.");
  return r as number;
}

function text(value: unknown, field: string, max = 160): string {
  if (
    typeof value !== "string" ||
    !value.trim() ||
    Buffer.byteLength(value) > max ||
    /[\u0000-\u001f\u007f-\u009f]/u.test(value)
  )
    throw new RouteError(422, `${field} must be 1 to ${max} bytes without control characters.`);
  return value.trim();
}

function write<T>(db: DatabaseSync, fn: () => T): T {
  db.exec("BEGIN IMMEDIATE");
  try {
    const result = fn();
    db.exec("COMMIT");
    return result;
  } catch (error) {
    db.exec("ROLLBACK");
    throw error;
  }
}

function freshnessPolicy(db: DatabaseSync): FreshnessPolicy {
  return getRecord<FreshnessPolicy>(db, "freshness", "policy")?.value ?? defaultFreshness;
}

async function custody(env: Readonly<Record<string, string | undefined>>) {
  const config = custodyConfig(env);
  if (!config || env.OIC_CONSOLE_DEMO === "1" || env.VERCEL)
    throw new RouteError(503, "The local custody connection is not configured; this action needs custody facts.");
  try {
    const catalog = readCatalog(await readCustody(config, "/local/v1/catalog"));
    return {
      catalog,
      exported: async () => readExport(await readCustody(config, "/v1/export")),
    };
  } catch (error) {
    if (error instanceof RouteError) throw error;
    throw new RouteError(502, "The custody service did not return a readable catalog.");
  }
}

function activePolicy(catalog: LocalCatalog): ActivePolicy {
  return catalog.policy as unknown as ActivePolicy;
}

function context(catalog: LocalCatalog) {
  return {
    vaults: catalog.vaults.map((v) => v.vault_id),
    assets: catalog.assets.map((a) => a.asset_id),
    destinations: [...new Set(catalog.destinations.map((d) => d.destination_id))],
  };
}

/**
 * A saved policy draft. Never active: activation needs the administrative
 * quorum. `proposed` drafts carry the custody `proposal_id` they were sent
 * as (`custody-api/v1/policy-drafts/{id}/propose`) and can no longer change.
 */
export type PolicyDraft = {
  draft_id: string;
  title: string;
  status: "draft" | "withdrawn" | "proposed";
  proposal_id?: string;
  base_policy_id: string;
  base_policy_epoch: number;
  content: PolicyContent;
  created_by: string;
  created_at: number;
  updated_by: string;
  updated_at: number;
};

/** A case owner assignment. The case itself always comes from custody facts. */
export type CaseAssignment = {
  ref: string;
  owner_user_id: string;
  note: string;
  assigned_by: string;
  assigned_at: number;
};

/**
 * Serve one console route. Opens and closes its own store connection and
 * maps `AuthError`/`RouteError` to their status; any other error is a 500
 * without detail.
 */
export async function handleConsoleRoute(
  request: Request,
  path: string,
  body: Record<string, unknown>,
  directory: string,
  env: Readonly<Record<string, string | undefined>> = process.env,
): Promise<RouteResult> {
  const db = openStore(directory);
  try {
    return await route(db, request, path, body, directory, env);
  } catch (error) {
    if (error instanceof AuthError || error instanceof RouteError)
      return { status: error.status, body: { error: error.message } };
    return {
      status: 500,
      body: { error: "Console state unavailable. Reload; do not reset saved state." },
    };
  } finally {
    db.close();
  }
}

async function route(
  db: DatabaseSync,
  request: Request,
  path: string,
  body: Record<string, unknown>,
  directory: string,
  env: Readonly<Record<string, string | undefined>>,
): Promise<RouteResult> {
  const method = request.method;
  const parts = path.split("/");
  const sso = ssoConfig(env);
  if (path === "session") {
    let principal: Principal | null = null;
    try {
      principal = authenticate(db, request);
    } catch {
      principal = null;
    }
    return { status: 200, body: {
      bootstrap_required: needsBootstrap(db),
      sso: sso ? { domain: sso.domain } : null,
      principal,
      // Company sign-in alone leaves nothing to confirm admin changes with.
      needs_passkey: sso !== null && principal !== null && !passkeyCounts(db).get(principal.user_id),
    } };
  }
  if (path === "session/sso") {
    if (!sso) throw new AuthError(403, "Company sign-in is not set up on this console.");
    const email = await ssoIdentity(request, sso);
    const { session } = write(db, () => ssoLogin(db, directory, email, sso.admin));
    return { status: 200, body: { signed_in: true }, cookie: sessionCookie(session, undefined, env) };
  }
  if (sso && parts[0] === "session" && parts[1] !== "logout")
    throw new AuthError(403, "This wallet only accepts ETO SSO.");
  if (parts[0] === "session" && parts[1] === "passkey") {
    if (parts[2] === "options") return { status: 200, body: write(db, () => passkeyLoginOptions(db, body, env)) };
    if (parts[2] === "enroll-options") return { status: 200, body: write(db, () => passkeyEnrollOptions(db, body, env)) };
    // Passkey login runs in autocommit, like password login, so a refused
    // attempt still counts toward the lockout and uses up its challenge.
    const result = parts[2] === "login" ? passkeyLogin(db, body, env) : write(db, () => passkeyEnroll(db, body, env));
    return { status: 200, body: { signed_in: true }, cookie: sessionCookie(result.session, undefined, env) };
  }
  if (parts[0] === "session") {
    if (parts[1] === "logout") {
      write(db, () => logout(db, request));
      return { status: 200, body: { signed_out: true }, cookie: sessionCookie("", 0, env) };
    }
    // Login runs in autocommit so a refused attempt still records its
    // failure count; a transaction would roll the lockout back.
    const result =
      parts[1] === "login"
        ? login(db, body)
        : write(db, () =>
            parts[1] === "bootstrap"
              ? bootstrapAdministrator(db, directory, body)
              : enroll(db, body),
          );
    return { status: 200, body: { signed_in: true }, cookie: sessionCookie(result.session, undefined, env) };
  }

  const principal = authenticate(db, request);

  if (path === "people" && method === "GET") return { status: 200, body: listPeople(db, principal) };
  if (path === "people/directory") {
    // Names and roles of active people, so anyone who can read funds can
    // see and choose case owners; no scopes, sessions or audit detail.
    requireCapability(principal, "funds.read");
    return {
      status: 200,
      body: listPeople(db, { ...principal, capabilities: [...principal.capabilities, "admin.read"] })
        .filter((p) => p.status === "active")
        .map(({ user_id, display_name, roles }) => ({ user_id, display_name, roles })),
    };
  }
  if (path === "people")
    // With company sign-in the person just signs in: no code to hand over.
    return { status: 201, body: write(db, () => (sso ? { user_id: invite(db, principal, body).user_id } : invite(db, principal, body))) };
  if (parts[0] === "people" && method === "PUT") {
    write(db, () => updatePerson(db, principal, parts[1], body));
    return { status: 200, body: listPeople(db, principal) };
  }
  if (parts[0] === "people")
    return {
      status: 200,
      body: write(db, () => offboardLogin(db, principal, parts[1], parts[2] === "disable")),
    };
  if (path === "audit" || path === "audit/export") {
    const query = new URL(request.url).searchParams;
    const filter = {
      actor: query.get("actor") ?? undefined,
      action: query.get("action") ?? undefined,
      since: query.has("since") ? Number(query.get("since")) : undefined,
    };
    if (path === "audit") return { status: 200, body: auditLog(db, principal, 500, filter) };
    const exported = exportAudit(db, principal, query.get("format") === "csv" ? "csv" : "json", filter);
    write(db, () => audit(db, principal.username, "audit.export", exported.filename, `${exported.records} records`));
    return { status: 200, body: null, download: exported };
  }
  if (path === "passkeys/options") return { status: 200, body: write(db, () => addPasskeyOptions(db, principal, env, sso !== null)) };
  if (path === "passkeys" && method === "GET")
    return { status: 200, body: { count: passkeyCounts(db).get(principal.user_id) ?? 0 } };
  // Autocommit, like sign-in: a refused password proof still counts toward the lockout.
  if (path === "passkeys") return { status: 201, body: addPasskey(db, principal, body, env, sso && (await ssoIdentity(request, sso))) };
  if (path === "approval-keys/options") return { status: 200, body: write(db, () => approvalKeyOptions(db, principal, env)) };
  if (path === "approval-keys")
    return method === "GET"
      ? { status: 200, body: listOwnApprovalKeys(db, principal) }
      : { status: 201, body: write(db, () => requestApprovalKey(db, principal, body, env)) };
  if (path === "admin-keys/options") return { status: 200, body: write(db, () => adminKeyOptions(db, principal, env)) };
  if (path === "admin-keys")
    return method === "GET" ? { status: 200, body: adminKeys(db, principal, env) } : { status: 201, body: write(db, () => saveAdminKey(db, principal, body, env)) };
  if (path === "admin-people") return { status: 201, body: write(db, () => proposeAdminPeople(db, principal)) };
  if (path === "settings") {
    requireCapability(principal, "funds.read");
    return { status: 200, body: { mainnet_enabled: mainnetEnabled(db) } };
  }
  if (path === "admin-changes" && method === "GET") return { status: 200, body: listAdminChanges(db, principal) };
  if (path === "admin-changes") return { status: 201, body: write(db, () => proposeAdminChange(db, principal, body)) };
  if (parts[0] === "admin-changes") {
    requireCapability(principal, "people.manage");
    if (parts[2] === "challenge") return { status: 200, body: write(db, () => stepUpOptions(db, principal, `admin-change:${parts[1]}`, env)) };
    if (parts[2] === "approve")
      return { status: 200, body: write(db, () => approveAdminChange(db, principal, parts[1], body.credential, env)) };
    return { status: 200, body: write(db, () => rejectAdminChange(db, principal, parts[1], body)) };
  }

  if (parts[0] === "super-wallet") {
    // The challenge for a permanent super wallet write; the custody bridge
    // (`super-wallet-server.ts`) checks the answer before forwarding.
    if (!canManageSuperWallet(principal) || !principal.vaults.includes("*"))
      throw new AuthError(403, "Super wallet management needs superwallet.manage on every vault.");
    return { status: 200, body: write(db, () => stepUpOptions(db, principal, stepUpAction(parts[1], parts[3]), env)) };
  }

  if (path === "freshness") {
    if (method === "GET") {
      requireCapability(principal, "funds.read");
      const saved = getRecord<FreshnessPolicy>(db, "freshness", "policy");
      return { status: 200, body: { policy: saved?.value ?? defaultFreshness, revision: saved?.revision ?? 0 } };
    }
    requireCapability(principal, "freshness.configure");
    const errors = validateFreshness(body.policy);
    if (errors.length) throw new RouteError(422, errors.join(" "));
    const next = write(db, () => {
      const r = putRecord(db, "freshness", "policy", body.policy, revision(body));
      if (r === null) throw new RouteError(409, "Thresholds changed in another request. Reload them.");
      audit(db, principal.username, "freshness.update", "policy", JSON.stringify(body.policy));
      return r;
    });
    return { status: 200, body: { policy: body.policy, revision: next } };
  }

  if (path === "cases" && method === "GET") {
    requireCapability(principal, "funds.read");
    return {
      status: 200,
      body: listRecords<CaseAssignment>(db, "case").map((r) => ({ ...r.value, revision: r.revision })),
    };
  }
  if (parts[0] === "cases") {
    requireCapability(principal, "case.assign");
    const ref = decodeURIComponent(path.slice("cases/".length));
    const owner = text(body.owner_user_id, "owner_user_id", 64);
    const people = listPeople(db, { ...principal, capabilities: [...principal.capabilities, "admin.read"] });
    const target = people.find((p) => p.user_id === owner);
    if (!target || target.status !== "active")
      throw new RouteError(422, "Assign the case to an active person.");
    if (!target.roles.some((r) => ["treasury_operator", "security_admin", "domain_operator"].includes(r)))
      throw new RouteError(422, "The owner needs a role that can act on cases (Proposer, Admin or Domain operator).");
    const note = typeof body.note === "string" ? body.note.slice(0, 500) : "";
    const value: CaseAssignment = { ref, owner_user_id: owner, note, assigned_by: principal.user_id, assigned_at: now() };
    const next = write(db, () => {
      const r = putRecord(db, "case", ref, value, revision(body));
      if (r === null) throw new RouteError(409, "Someone else changed this case's owner. Reload the case.");
      audit(db, principal.username, "case.assign", ref, `owner=${owner}`);
      return r;
    });
    return { status: 200, body: { ...value, revision: next } };
  }

  if (path === "policy-drafts" && method === "GET") {
    requireCapability(principal, "admin.read");
    return {
      status: 200,
      body: listRecords<PolicyDraft>(db, "policy-draft").map((r) => ({ ...r.value, revision: r.revision })),
    };
  }
  if (parts[0] === "policy-drafts") {
    requireCapability(principal, "config.request");
    const { catalog } = await custody(env);
    const active = activePolicy(catalog);
    if (path === "policy-drafts") {
      const draft: PolicyDraft = {
        draft_id: id("draft"),
        title: text(body.title, "title", 120),
        status: "draft",
        base_policy_id: active.policy_id,
        base_policy_epoch: active.policy_epoch,
        content: contentOf(active),
        created_by: principal.user_id,
        created_at: now(),
        updated_by: principal.user_id,
        updated_at: now(),
      };
      write(db, () => {
        putRecord(db, "policy-draft", draft.draft_id, draft, 0);
        audit(db, principal.username, "policy.draft_create", draft.draft_id, `base epoch ${draft.base_policy_epoch}`);
      });
      return { status: 201, body: { ...draft, revision: 1 } };
    }
    const saved = getRecord<PolicyDraft>(db, "policy-draft", parts[1]);
    if (!saved) throw new RouteError(422, "No such draft.");
    if (saved.value.status !== "draft")
      throw new RouteError(409, saved.value.status === "proposed" ? "This draft was proposed and can no longer change. Start a new draft." : "This draft was withdrawn.");
    const draft = { ...saved.value, updated_by: principal.user_id, updated_at: now() };
    if (parts[2] === "withdraw") draft.status = "withdrawn";
    else {
      const errors = validateDraft(body.content, context(catalog));
      if (errors.length) throw new RouteError(422, errors.join(" "));
      draft.content = body.content as PolicyContent;
      if (body.title !== undefined) draft.title = text(body.title, "title", 120);
    }
    const next = write(db, () => {
      const r = putRecord(db, "policy-draft", draft.draft_id, draft, revision(body));
      if (r === null) throw new RouteError(409, "This draft changed in another request. Reload it.");
      audit(db, principal.username, parts[2] === "withdraw" ? "policy.draft_withdraw" : "policy.draft_update", draft.draft_id);
      return r;
    });
    return { status: 200, body: { ...draft, revision: next } };
  }

  if (path === "migrations" && method === "GET") {
    requireCapability(principal, "funds.read");
    // To list manifests to a vault-scoped principal, keep only those whose
    // target deposit address belongs to one of its vaults; an unscoped
    // principal sees every manifest without a custody read.
    let vaultOf: Map<string, string> | null = null;
    if (!principal.vaults.includes("*")) {
      const ops = await (await custody(env)).exported();
      vaultOf = new Map(ops.deposits.map((d) => [d.deposit_address_id, d.vault_id]));
    }
    return {
      status: 200,
      body: listRecords<Manifest>(db, "migration")
        .filter((r) => !vaultOf || vaultAllowed(principal, vaultOf.get(r.value.target_deposit_address_id) ?? ""))
        .map((r) => ({ ...r.value, revision: r.revision })),
    };
  }
  if (parts[0] === "migrations") return migration(db, principal, path, parts, body, env);
  throw new RouteError(404, "Unknown console command or query.");
}

async function migration(
  db: DatabaseSync,
  principal: Principal,
  path: string,
  parts: string[],
  body: Record<string, unknown>,
  env: Readonly<Record<string, string | undefined>>,
): Promise<RouteResult> {
  const approve = parts[2] === "approve";
  requireCapability(principal, approve ? "migration.approve" : "migration.manage");
  const { catalog, exported } = await custody(env);
  const ops = await exported();
  const targets = receiveTargets(ops, catalog, freshnessPolicy(db), now());
  const setup = JSON.parse(
    (db.prepare("SELECT value FROM setup WHERE id = 1").get() as { value: string }).value,
  ) as Setup;

  if (path === "migrations") {
    const target = targets.find((t) => t.deposit.deposit_address_id === body.target_deposit_address_id);
    if (!target) throw new RouteError(422, "Choose an enrolled target deposit address.");
    if (!vaultAllowed(principal, target.deposit.vault_id))
      throw new RouteError(403, "The target address belongs to a vault outside your scope.");
    const asset = typeof body.asset_id === "string" ? body.asset_id : "";
    if (!target.deposit.supported_assets.includes(asset))
      throw new RouteError(422, "Choose an asset the target address accepts.");
    if (!Array.isArray(body.rows) || !body.rows.length || body.rows.length > 200)
      throw new RouteError(422, "Add 1 to 200 source rows.");
    const rows: ManifestRow[] = body.rows.map((raw, index) => {
      const r = (raw ?? {}) as Record<string, unknown>;
      const source = setup.inventory.find(
        (a) => a.address === r.source_address && a.network === r.source_network,
      );
      if (!source)
        throw new RouteError(422, `Row ${index + 1}: source must be a saved watch-only inventory address.`);
      const amount = typeof r.amount_base_units === "string" ? r.amount_base_units : "";
      if (!/^(0|[1-9][0-9]{0,38})$/.test(amount))
        throw new RouteError(422, `Row ${index + 1}: amount must be a decimal base-unit integer string.`);
      return {
        row_id: String(index + 1),
        canary: r.canary === true,
        source_network: source.network,
        source_address: source.address,
        source_label: source.label,
        amount_base_units: amount,
        external_reference: text(r.external_reference, `Row ${index + 1} external_reference`, 80),
        status: "planned",
        instructed_at: null,
        source_ack_reference: null,
        movement_id: null,
        note: "",
        updated_by: principal.user_id,
        updated_at: now(),
      };
    });
    if (rows.filter((r) => r.canary).length !== 1)
      throw new RouteError(422, "Mark exactly one row as the canary.");
    const manifest: Manifest = {
      manifest_id: id("migration"),
      name: text(body.name, "name", 80),
      purpose: text(body.purpose, "purpose", 160),
      owner_user_id: principal.user_id,
      target_deposit_address_id: target.deposit.deposit_address_id,
      target_address: target.deposit.address_display,
      network_id: target.deposit.network_id,
      asset_id: asset,
      status: "draft",
      created_by: principal.user_id,
      created_at: now(),
      approved_by: null,
      approved_at: null,
      revision: 1,
      rows,
    };
    write(db, () => {
      putRecord(db, "migration", manifest.manifest_id, manifest, 0);
      audit(db, principal.username, "migration.create", manifest.manifest_id, `${rows.length} rows`);
    });
    return { status: 201, body: { ...manifest, revision: 1 } };
  }

  const saved = getRecord<Manifest>(db, "migration", parts[1]);
  if (!saved) throw new RouteError(422, "No such migration manifest.");
  const manifest = structuredClone(saved.value);
  const target = targets.find((t) => t.deposit.deposit_address_id === manifest.target_deposit_address_id);
  // To act on an existing manifest (edit a row, instruct, acknowledge, link a
  // receipt or approve), the principal must be scoped to its target vault; a
  // target no longer in the export is allowed only to unscoped principals.
  if (!vaultAllowed(principal, target?.deposit.vault_id ?? ""))
    throw new RouteError(403, "The target address belongs to a vault outside your scope.");
  const canary = manifest.rows.find((r) => r.canary)!;
  let action = "";
  if (approve) {
    if (manifest.owner_user_id === principal.user_id)
      throw new RouteError(403, "The manifest owner cannot approve its batch; another Admin must.");
    if (manifest.status !== "draft") throw new RouteError(409, "This batch is already approved.");
    if (canary.status !== "received")
      throw new RouteError(409, "Link the canary's chain receipt before approving the remaining batch.");
    manifest.status = "approved";
    manifest.approved_by = principal.user_id;
    manifest.approved_at = now();
    action = "migration.approve";
  } else {
    const row = manifest.rows.find((r) => r.row_id === parts[3]);
    if (!row) throw new RouteError(422, "No such row.");
    const step = parts[4];
    if (!step) {
      if (row.status !== "planned" && row.status !== "excluded")
        throw new RouteError(409, "Only planned or excluded rows can be edited; this row is already in motion.");
      const amount = typeof body.amount_base_units === "string" ? body.amount_base_units : "";
      if (!/^(0|[1-9][0-9]{0,38})$/.test(amount))
        throw new RouteError(422, "amount must be a decimal base-unit integer string.");
      row.amount_base_units = amount;
      row.external_reference = text(body.external_reference, "external_reference", 80);
      row.status = body.excluded === true ? "excluded" : "planned";
      if (row.canary && row.status === "excluded") throw new RouteError(422, "The canary row cannot be excluded.");
      row.note = typeof body.note === "string" ? body.note.slice(0, 500) : row.note;
      action = "migration.row_update";
    } else if (step === "instruct") {
      if (row.status !== "planned") throw new RouteError(409, "Only a planned row can be instructed.");
      if (!row.canary && manifest.status !== "approved")
        throw new RouteError(409, "Approve the batch after the canary is received before instructing other rows.");
      const blocking = gapReport(manifest, row, target, manifest.rows).filter((g) => g.severity === "blocking");
      if (blocking.length) throw new RouteError(409, blocking.map((g) => g.message).join(" "));
      row.status = "instructed";
      row.instructed_at = now();
      action = "migration.instruct";
    } else if (step === "source-ack") {
      if (row.status !== "instructed") throw new RouteError(409, "Record the source acknowledgement after instructing the row.");
      row.source_ack_reference = text(body.reference, "reference", 120);
      row.status = "source_acknowledged";
      action = "migration.source_ack";
    } else {
      if (row.status !== "instructed" && row.status !== "source_acknowledged")
        throw new RouteError(409, "Link a receipt only for an instructed row.");
      const movement = ops.movements.find((m) => m.movement_id === body.movement_id);
      const linkedElsewhere = listRecords<Manifest>(db, "migration").some((m) =>
        m.value.rows.some(
          (r) => r.movement_id === body.movement_id && !(m.id === manifest.manifest_id && r.row_id === row.row_id),
        ),
      );
      const problems = receiptProblems(manifest, row, movement, linkedElsewhere);
      if (problems.length) throw new RouteError(409, problems.join(" "));
      row.movement_id = movement!.movement_id;
      row.status = "received";
      action = "migration.receipt";
    }
    row.updated_by = principal.user_id;
    row.updated_at = now();
  }
  const next = write(db, () => {
    const r = putRecord(db, "migration", manifest.manifest_id, manifest, revision(body));
    if (r === null) throw new RouteError(409, "This manifest changed in another request. Reload it.");
    audit(db, principal.username, action, manifest.manifest_id, parts[3] ? `row ${parts[3]}` : "");
    return r;
  });
  return { status: 200, body: { ...manifest, revision: next } };
}
