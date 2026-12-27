/**
 * The custody bridge behind `/custody-api/v1/*`
 * (`src/app/custody-api/v1/[...path]/route.ts`): forwards an allowlisted set
 * of reads and transfer commands to the loopback custody API configured by
 * `OIC_CONSOLE_CUSTODY_ORIGIN`, `OIC_CONSOLE_CUSTODY_TOKEN`, and optionally
 * `OIC_CONSOLE_CUSTODY_READ_TOKEN`, after the signed-in person's capability
 * and vault scope are checked. See {@link handleCustody} for the order of
 * checks. Tests: `tests/custody.test.ts`.
 */
import { Buffer } from "node:buffer";
import type { DatabaseSync } from "node:sqlite";
import {
  AuthError,
  audit,
  authenticate,
  requireCapability,
  stepUp,
  vaultAllowed,
  type Principal,
} from "./auth";
import { consoleRequestAllowed } from "./boundary";
import { handleCustodyAdmin, isCustodyAdminPath } from "./custody-admin";
import { openStore } from "./store";
import {
  authorizeSuperWallet,
  isSuperWalletPath,
  superWalletFailure,
  superWalletStepUp,
  superWalletUpstream,
} from "./super-wallet-server";

const MAX_BODY = 1024 * 1024;
const TIMEOUT_MS = 30000;
const responseHeaders = {
  "Content-Type": "application/json",
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
};

function failure(status: number, error: string, outcomeUnknown = false) {
  return Response.json(
    { error, outcome_unknown: outcomeUnknown },
    { status, headers: responseHeaders },
  );
}

// Keep this list narrower than the backend: no approval grant ingestion,
// simulator controls, administrative updates, or caller-selected upstream URL.
function upstreamPath(path: string, method: string): string | null {
  if (isSuperWalletPath(path)) return superWalletUpstream(path, method);
  if (method === "GET" && path === "catalog") return "/local/v1/catalog";
  if (method === "GET" && path === "status") return "/local/v1/status";
  if (method === "GET" && path === "intents") return "/local/v1/intents";
  if (method === "GET" && path === "assets") return "/v1/assets";
  if (method === "GET" && path === "freezes") return "/v1/freezes";
  if (method === "GET" && path === "signers") return "/v1/signers";
  if (method === "GET" && path === "recovery-drills") return "/v1/recovery-drills";
  if (method === "GET" && path === "signer-trust") return "/v1/signer-trust";
  if (method === "GET" && path === "approval-credentials") return "/v1/approval-credentials";
  if (method === "POST" && path === "intents") return "/v1/intents";
  if (method === "POST" && path === "approval-credentials/retirements")
    return "/v1/approval-credentials/retirements";
  if (method === "GET" && ["events", "export"].includes(path)) {
    return `/v1/${path}`;
  }
  const parts = path.split("/");
  const [resource, encodedId, action] = parts;
  if (parts.length < 2 || parts.length > 3) return null;
  let id: string;
  try {
    id = decodeURIComponent(encodedId);
  } catch {
    return null;
  }
  if (!/^[\x21-\x7e]{1,128}$/.test(id) || id === "." || id === "..") {
    return null;
  }
  const allowed =
    (resource === "intents" &&
      ((method === "GET" && (!action || action === "preview")) ||
        (method === "POST" && ["submit", "cancel"].includes(action)))) ||
    (resource === "operations" &&
      ((method === "GET" && (!action || action === "evidence" || action === "sources")) ||
        (method === "POST" && (action === "refresh" || action === "rebroadcast")))) ||
    (resource === "wallets" && method === "GET" && (action === "balances" || action === "chain-balances"));
  if (!allowed) return null;
  return `/v1/${resource}/${encodeURIComponent(id)}${action ? `/${action}` : ""}`;
}

function eventQuery(query: URLSearchParams): string | null {
  for (const key of query.keys()) {
    if (!["after", "limit"].includes(key) || query.getAll(key).length !== 1) {
      return null;
    }
  }
  const after = query.get("after");
  const limit = query.get("limit");
  if (
    (after !== null &&
      (!/^(0|[1-9][0-9]{0,19})$/.test(after) ||
        BigInt(after) > 18446744073709551615n)) ||
    (limit !== null &&
      (!/^[1-9][0-9]{0,3}$/.test(limit) || Number(limit) > 1000))
  ) {
    return null;
  }
  return query.size ? `?${query}` : "";
}


/** Validated upstream connection: loopback origin plus the two bearers. */
type CustodyConfig = { origin: string; write: string; read: string };

const BEARER = /^[A-Za-z0-9._~+/-]+=*$/;

/**
 * Read the custody connection from the server environment. Refuses (returns
 * null) anything but an IPv4-loopback HTTP origin without path, query or
 * credentials, and bearers outside the RFC 6750 token alphabet.
 * `OIC_CONSOLE_CUSTODY_READ_TOKEN` is the optional read-only bearer used for
 * every read; without it reads fall back to the operator bearer.
 */
export function custodyConfig(
  env: Readonly<Record<string, string | undefined>>,
): CustodyConfig | null {
  try {
    const origin = new URL(
      env.OIC_CONSOLE_CUSTODY_ORIGIN ?? "http://127.0.0.1:8787",
    );
    const write = env.OIC_CONSOLE_CUSTODY_TOKEN;
    const read = env.OIC_CONSOLE_CUSTODY_READ_TOKEN || write;
    if (
      origin.protocol !== "http:" ||
      origin.hostname !== "127.0.0.1" ||
      origin.pathname !== "/" ||
      origin.username ||
      origin.password ||
      origin.search ||
      origin.hash ||
      !write ||
      !read ||
      !BEARER.test(write) ||
      !BEARER.test(read)
    )
      return null;
    return { origin: origin.origin, write, read };
  } catch {
    return null;
  }
}

/**
 * GET a custody JSON resource with the read bearer and parse it. Used by the
 * console server for its own checks (vault scope, migration receipts,
 * policy-draft bases). Throws on any non-200, non-JSON or unparsable reply.
 */
export async function readCustody(
  config: CustodyConfig,
  path: string,
): Promise<unknown> {
  const response = await fetch(`${config.origin}${path}`, {
    headers: { Accept: "application/json", Authorization: `Bearer ${config.read}` },
    cache: "no-store",
    redirect: "manual",
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (
    response.status !== 200 ||
    response.headers.get("content-type")?.split(";")[0] !== "application/json"
  ) {
    await response.body?.cancel();
    throw new Error(`custody read ${path} failed (${response.status})`);
  }
  return JSON.parse(await response.text());
}

// Reject JSON whose numbers JavaScript would round, before a parse/stringify
// round trip filters it for a vault-scoped person.
function safeJson(text: string): unknown {
  const value: unknown = JSON.parse(text);
  const walk = (v: unknown): void => {
    if (typeof v === "number" && !Number.isSafeInteger(v)) throw new Error("unsafe number");
    if (v && typeof v === "object") Object.values(v).forEach(walk);
  };
  walk(value);
  return value;
}

type Wallet = { chain_wallet_id: string; vault_id: string; network_id: string };

/**
 * Narrow a read response to the person's vaults. Returns the original bytes
 * for unscoped (`["*"]`) people. Throws AuthError(403) for a single record
 * outside scope and for whole-installation exports, which the API cannot
 * filter by vault.
 */
async function scopeResponse(
  principal: Principal,
  config: CustodyConfig,
  path: string,
  text: string,
): Promise<string> {
  if (principal.vaults.includes("*")) return text;
  const denied = () => {
    throw new AuthError(403, "This record belongs to a vault outside your scope.");
  };
  const [resource, , action] = path.split("/");
  // The asset registry is institution-wide display data, like token symbols.
  if (path === "assets") return text;
  // The global halt applies to everyone; vault freezes only within scope.
  if (path === "freezes")
    return JSON.stringify(
      (safeJson(text) as { scope: unknown }[]).filter(
        (f) => f.scope === "global" || vaultAllowed(principal, String((f.scope as { vault?: { vault_id?: unknown } }).vault?.vault_id ?? "")),
      ),
    );
  // The signer roster is institution-wide status: keys, generations and
  // halts, no balances or transfers.
  if (path === "signers") return text;
  if (path === "recovery-drills")
    throw new AuthError(403, "Recovery drills name transfers from every vault, and your access is limited to specific vaults.");
  // The custody API reads signer trust only with read on every vault, as
  // it names every approver in the institution.
  if (path === "signer-trust")
    throw new AuthError(403, "Signer trust names every approver in the institution, and your access is limited to specific vaults.");
  if (path === "events" || path === "export")
    throw new AuthError(
      403,
      "Export denied: the event log and custody export span every vault, and your access is limited to specific vaults. The custody API has no vault-filtered export yet.",
    );
  const catalog = safeJson(
    JSON.stringify(await readCustody(config, "/local/v1/catalog")),
  ) as { wallets: Wallet[]; vaults: { vault_id: string }[] };
  const wallets = new Set(
    catalog.wallets
      .filter((w) => vaultAllowed(principal, w.vault_id))
      .map((w) => w.chain_wallet_id),
  );
  if (path === "catalog") {
    const value = safeJson(text) as typeof catalog;
    return JSON.stringify({
      ...value,
      vaults: value.vaults.filter((v) => vaultAllowed(principal, v.vault_id)),
      wallets: value.wallets.filter((w) => wallets.has(w.chain_wallet_id)),
    });
  }
  if (path === "status") {
    const value = safeJson(text) as {
      balances: { holdings: { chain_wallet_id: string } | null; network_id?: string }[];
      checkpoints: { body: { balances: { chain_wallet_id: string }[] } }[];
    };
    // A refused row has no holdings and names only its network, so it is
    // kept only when every wallet on that network is in scope.
    const scopedNetwork = (network: string | undefined) =>
      network !== undefined &&
      catalog.wallets.some((w) => w.network_id === network) &&
      catalog.wallets
        .filter((w) => w.network_id === network)
        .every((w) => wallets.has(w.chain_wallet_id));
    return JSON.stringify({
      ...value,
      balances: value.balances.filter((b) =>
        b.holdings ? wallets.has(b.holdings.chain_wallet_id) : scopedNetwork(b.network_id),
      ),
      checkpoints: value.checkpoints.filter((c) =>
        c.body.balances.every((b) => wallets.has(b.chain_wallet_id)),
      ),
    });
  }
  if (path === "intents") {
    const ids = safeJson(text) as string[];
    const kept: string[] = [];
    for (const id of ids.slice(0, 500)) {
      const intent = (await readCustody(config, `/v1/intents/${encodeURIComponent(id)}`)) as {
        intent: { vault_id: string };
      };
      if (vaultAllowed(principal, intent.intent.vault_id)) kept.push(id);
    }
    return JSON.stringify(kept);
  }
  const value = safeJson(text) as Record<string, unknown>;
  if (resource === "intents") {
    const intent = (action === "preview"
      ? (value.package as { intent: { vault_id: string } }).intent
      : (value.intent as { vault_id: string })) ?? denied();
    if (!vaultAllowed(principal, intent.vault_id)) denied();
    return text;
  }
  if (resource === "wallets") {
    const id = decodeURIComponent(path.split("/")[1]);
    if (!wallets.has(id)) denied();
    return text;
  }
  if (resource === "operations") {
    const family = String(value.operation_family_id ?? "");
    if (!(await familyAllowed(principal, config, family))) denied();
    return text;
  }
  denied();
  return text;
}

// An operation family belongs to the vault of the intent that created it.
async function familyAllowed(
  principal: Principal,
  config: CustodyConfig,
  family: string,
): Promise<boolean> {
  const ids = (await readCustody(config, "/local/v1/intents")) as string[];
  for (const id of ids.slice(0, 500)) {
    const record = (await readCustody(config, `/v1/intents/${encodeURIComponent(id)}`)) as {
      intent: { vault_id: string };
      built: { candidate: { operation_family_id: string } };
    };
    if (record.built.candidate.operation_family_id === family)
      return vaultAllowed(principal, record.intent.vault_id);
  }
  return false;
}

/**
 * Local custody bridge: forwards an allowlisted `/custody-api/v1/*` request to
 * the loopback custody API on behalf of the signed-in person.
 *
 * Order of checks: hosted-sample block, origin/CSRF boundary, route
 * allowlist, query validation, connection config, then the person's session
 * (`auth.ts`), capability and vault scope. Reads use the read-only bearer
 * when `OIC_CONSOLE_CUSTODY_READ_TOKEN` is set; create, submit and cancel use
 * the operator bearer and need `transfer.propose`; refresh needs
 * `operation.refresh`; events and export need `evidence.export` and
 * unrestricted vault scope; super wallet routes are checked by
 * `super-wallet-server.ts`. It is unavailable in hosted samples and never
 * forwards approval grants, simulator controls or administrative updates.
 * Tests: `tests/custody.test.ts`.
 */
export async function handleCustody(
  request: Request,
  env: Readonly<Record<string, string | undefined>> = process.env,
): Promise<Response> {
  if (env.OIC_CONSOLE_DEMO === "1" || env.VERCEL) {
    return failure(403, "Custody integration is disabled in hosted samples.");
  }
  if (!consoleRequestAllowed(request)) {
    return failure(403, "Console request origin is not allowed.");
  }
  const url = new URL(request.url);
  const prefix = "/custody-api/v1/";
  if (!url.pathname.startsWith(prefix)) return failure(404, "Route not found.");
  const path = url.pathname.slice(prefix.length);
  if (isCustodyAdminPath(path, request.method)) {
    if (url.search) return failure(400, "Invalid custody query parameters.");
    return handleCustodyAdmin(request, path, env);
  }
  const upstream = upstreamPath(path, request.method);
  if (!upstream)
    return failure(404, "Custody route or action is not available.");
  const query = path === "events" ? eventQuery(url.searchParams) : "";
  if (query === null || (path !== "events" && url.search)) {
    return failure(400, "Invalid custody query parameters.");
  }

  const config = custodyConfig(env);
  if (!config)
    return failure(503, "The local custody connection is not configured.");
  if (!env.OIC_CONSOLE_STATE_DIR)
    return failure(503, "OIC_CONSOLE_STATE_DIR is not configured; console sign-in is unavailable.");

  const mutation = request.method === "POST";
  const action = path.split("/")[2];
  let principal: Principal;
  let db: DatabaseSync | undefined;
  try {
    db = openStore(env.OIC_CONSOLE_STATE_DIR);
    principal = authenticate(db, request);
    if (isSuperWalletPath(path)) authorizeSuperWallet(principal, path, request.method);
    else requireCapability(
      principal,
      !mutation
        ? path === "events" || path === "export"
          ? "evidence.export"
          : "funds.read"
        : path === "approval-credentials/retirements"
          ? "people.manage"
          : action === "refresh" || action === "rebroadcast"
            ? "operation.refresh"
            : "transfer.propose",
    );
  } catch (error) {
    if (error instanceof AuthError) return failure(error.status, error.message);
    return failure(500, "Console identity storage is unavailable.");
  } finally {
    db?.close();
  }

  const headers: Record<string, string> = {
    Accept: "application/json",
    // The device relay's session poll needs the operator bearer's `submit`.
    Authorization: `Bearer ${mutation || /^users\/[0-9a-f]{64}\/sessions$/.test(path) ? config.write : config.read}`,
  };
  let body: string | undefined;
  if (mutation) {
    if (path === "intents") {
      const key = request.headers.get("idempotency-key");
      if (!key || !/^[\x21-\x7e]{1,128}$/.test(key)) {
        return failure(
          400,
          "A stable Idempotency-Key is required for this intent.",
        );
      }
      headers["Idempotency-Key"] = key;
      if (
        request.headers.get("content-type")?.split(";")[0] !==
        "application/json"
      ) {
        return failure(415, "Intent requests require application/json.");
      }
    }
    try {
      // Bound the stream, not just Content-Length, which may be absent or false.
      const reader = request.body?.getReader();
      const chunks: Uint8Array[] = [];
      let size = 0;
      if (reader) {
        try {
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            size += value.byteLength;
            if (size > MAX_BODY) {
              await reader.cancel();
              return failure(413, "Custody request exceeds 1 MiB.");
            }
            chunks.push(value);
          }
        } finally {
          reader.releaseLock();
        }
      }
      if (path === "approval-credentials/retirements") {
        // Only `{ person_id, reason }` for a console member who is offboarded
        // goes upstream; the bridge rebuilds the body from those two fields.
        const value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks))) as {
          person_id?: unknown;
          reason?: unknown;
        };
        if (typeof value.person_id !== "string" || typeof value.reason !== "string" || !value.reason.trim())
          return failure(400, "Name the person_id and a reason.");
        let person: { status: string } | undefined;
        const people = openStore(env.OIC_CONSOLE_STATE_DIR);
        try {
          person = people.prepare("SELECT status FROM users WHERE user_id = ?").get(value.person_id) as { status: string } | undefined;
        } finally {
          people.close();
        }
        if (person?.status !== "disabled")
          return failure(409, "Offboard the person in the console before retiring their approval key.");
        body = JSON.stringify({ person_id: value.person_id, reason: value.reason.trim() });
        headers["Content-Type"] = "application/json";
      } else if (size) {
        if (path !== "intents" && !isSuperWalletPath(path)) {
          return failure(400, "This custody action does not accept a body.");
        }
        body = new TextDecoder("utf-8", { fatal: true }).decode(
          Buffer.concat(chunks),
        );
        const value: unknown = JSON.parse(body);
        // Super wallet bodies are not intents (a session answer may be the
        // JSON string "aborted"); their routes need every vault already.
        if (!isSuperWalletPath(path)) {
          if (value === null || typeof value !== "object" || Array.isArray(value))
            return failure(400, "An intent JSON object is required.");
          const vault = (value as { vault_id?: unknown }).vault_id;
          if (
            !principal.vaults.includes("*") &&
            (typeof vault !== "string" || !vaultAllowed(principal, vault))
          )
            return failure(403, "You cannot propose from a vault outside your scope. No intent was created.");
          // The intent names the signed-in member as proposer, so the custody
          // authority refuses that member's own approval of it.
          if ((value as { proposer_credential_id?: unknown }).proposer_credential_id !== principal.user_id)
            return failure(403, "An intent must name you as its proposer. No intent was created.");
        }
        headers["Content-Type"] = "application/json";
      } else if (path === "intents") {
        return failure(400, "An intent JSON object is required.");
      }
    } catch {
      return failure(
        400,
        "The custody request body could not be read as JSON.",
      );
    }
    // Escrow withdrawal and network delegation are permanent: check the
    // person's passkey step-up for this user and action, record it, and
    // forward the body without it. A refused step-up sends nothing.
    const stepUpFor = superWalletStepUp(path, request.method);
    if (stepUpFor) {
      const value: unknown = body ? JSON.parse(body) : null;
      const { step_up, ...rest } = (
        value && typeof value === "object" && !Array.isArray(value) ? value : {}
      ) as Record<string, unknown>;
      if (!step_up)
        return failure(403, "This permanent change needs a fresh passkey step-up. Nothing was sent.");
      let checked: DatabaseSync | undefined;
      try {
        checked = openStore(env.OIC_CONSOLE_STATE_DIR);
        checked.exec("BEGIN IMMEDIATE");
        try {
          stepUp(checked, principal, stepUpFor, step_up, env);
          audit(checked, principal.username, "superwallet.step_up", stepUpFor, "passkey step-up");
          checked.exec("COMMIT");
        } catch (error) {
          checked.exec("ROLLBACK");
          throw error;
        }
      } catch (error) {
        if (error instanceof AuthError) return failure(error.status, `${error.message} Nothing was sent.`);
        return failure(500, "Console identity storage is unavailable. Nothing was sent.");
      } finally {
        checked?.close();
      }
      body = JSON.stringify(rest);
      headers["Content-Type"] = "application/json";
    }
    // Submit, cancel and refresh act on an existing record: check its vault
    // with the read bearer before forwarding the mutation.
    if (path !== "intents" && path !== "approval-credentials/retirements" && !principal.vaults.includes("*")) {
      try {
        const [resource, encoded] = path.split("/");
        const id = decodeURIComponent(encoded);
        const allowed =
          resource === "intents"
            ? vaultAllowed(
                principal,
                ((await readCustody(config, `/v1/intents/${encodeURIComponent(id)}`)) as {
                  intent: { vault_id: string };
                }).intent.vault_id,
              )
            : await familyAllowed(principal, config, id);
        if (!allowed)
          return failure(403, "This record belongs to a vault outside your scope. Nothing was sent.");
      } catch {
        return failure(502, "Scope could not be checked against the custody service. Nothing was sent.");
      }
    }
  }

  // Record every forwarded proposal, submission, cancellation and refresh
  // in the console audit log before it is sent, so an unknown outcome is
  // still on record. The custody event log records what the authority did.
  if (mutation) {
    let audited: DatabaseSync | undefined;
    try {
      audited = openStore(env.OIC_CONSOLE_STATE_DIR);
      const intentId = path === "intents" && body ? String((JSON.parse(body) as { intent_id?: unknown }).intent_id ?? "") : "";
      audit(
        audited,
        principal.username,
        path === "intents" ? "custody.intent_propose" : `custody.${path.split("/")[0]}_${action}`,
        path === "intents" ? intentId : decodeURIComponent(path.split("/")[1] ?? ""),
        "sent to the custody service",
      );
    } catch {
      return failure(500, "Console audit storage is unavailable. Nothing was sent.");
    } finally {
      audited?.close();
    }
  }

  const unknown =
    "The custody service did not confirm the outcome. Inspect the existing intent and operation before repeating any action; do not create a replacement payment.";
  try {
    const response = await fetch(`${config.origin}${upstream}${query}`, {
      method: request.method,
      headers,
      body,
      cache: "no-store",
      redirect: "manual",
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    if (response.status >= 300 && response.status < 400) {
      await response.body?.cancel();
      return failure(
        502,
        mutation ? unknown : "The custody service redirected unexpectedly.",
        mutation,
      );
    }
    if (!response.ok) {
      if (isSuperWalletPath(path)) return await superWalletFailure(response, mutation);
      // A mutation refused with a known definitive error code did not happen:
      // report the backend's {code, detail} envelope (sanitized) instead of
      // the unknown-outcome message. Any other failure — ISSUANCE_UNCERTAIN,
      // an unknown code, an unreadable body — keeps the fail-safe unknown
      // message, and no other backend body text is ever reflected.
      if (
        mutation &&
        response.status >= 400 &&
        response.status < 500 &&
        response.headers.get("content-type")?.split(";")[0] ===
          "application/json"
      ) {
        // Reflect only the backend's error CODE, never its detail text: a
        // detail can carry sensitive diagnostics (for example a
        // credential-bearing RPC URL). The explanation shown is authored
        // here, per code. Only the create route is ever definitive: no
        // signing can have happened for an intent whose create returned
        // 4xx. On submit, several codes (NOT_FOUND from a missing
        // broadcaster client, STALE_EVIDENCE from a chain client) can
        // arrive AFTER a signature exists, so every submit, cancel, or
        // refresh error keeps the fail-safe unknown-outcome instruction,
        // with the code named for context.
        const explain: Record<string, string> = {
          POLICY_DENIED: "policy refused this action",
          INVALID_REQUEST: "the request was invalid",
          SCOPE_MISMATCH: "this credential lacks the required permission",
          NOT_FOUND: "the custody service does not know this record",
          APPROVAL_REQUIRED: "the approval quorum is incomplete",
          STALE_EVIDENCE:
            "the chain evidence for this request was too old or could not be confirmed",
          BUDGET_EXCEEDED:
            "a policy budget or rolling limit refused this amount",
        };
        let code: string | undefined;
        try {
          const raw = await response.text();
          if (raw.length <= 4096) {
            const parsed: unknown = JSON.parse(raw);
            if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
              const claimed = (parsed as { code?: unknown }).code;
              if (
                typeof claimed === "string" &&
                /^[A-Z0-9_]{1,64}$/.test(claimed)
              ) {
                code = claimed;
              }
            }
          }
        } catch {
          // Unreadable body: report without a code.
        }
        const meaning = code ? explain[code] : undefined;
        // The broadcaster refuses a rebroadcast before handing any bytes to
        // the chain; the earlier attempts and their uncertainty still stand.
        const refusedRebroadcast: Record<string, string> = {
          CONFLICT: "a cancellation was requested or the outcome is already final",
          ISSUANCE_UNCERTAIN: "evidence sources disagreed about this transaction, so the operation is quarantined",
          NOT_FOUND: "no signed transaction is recorded for this operation",
        };
        if (action === "rebroadcast" && code && refusedRebroadcast[code]) {
          return failure(
            response.status,
            `The custody service refused the rebroadcast (${code}): ${refusedRebroadcast[code]}. The signed bytes were not sent again; earlier attempts are unchanged.`,
            false,
          );
        }
        if (path === "intents" && code && meaning) {
          return failure(
            response.status,
            `The custody service rejected this request (${code}): ${meaning}. No intent was created.`,
            false,
          );
        }
        return failure(
          response.status,
          code && meaning
            ? `The custody service reported ${code}: ${meaning}. ${unknown}`
            : unknown,
          true,
        );
      }
      if (path === "signer-trust" && (response.status === 404 || response.status === 400)) {
        // 404: this custody service predates signer trust governance;
        // 400 UNSUPPORTED_CAPABILITY: it has not installed a configuration.
        const code = response.status === 400 ? ((await response.json().catch(() => null)) as { code?: unknown } | null)?.code : undefined;
        return failure(
          response.status,
          response.status === 404
            ? "This custody service does not expose signer trust governance (GET /v1/signer-trust), so signer trust changes cannot be shown here."
            : code === "UNSUPPORTED_CAPABILITY"
              ? "This deployment has not installed a signer trust configuration, so there is nothing in force and no change to review."
              : `The custody service could not return this record (${response.status}).`,
        );
      }
      await response.body?.cancel();
      return failure(
        response.status,
        mutation
          ? unknown
          : `The custody service could not return this record (${response.status}).`,
        mutation,
      );
    }
    if (
      response.headers.get("content-type")?.split(";")[0] !== "application/json"
    ) {
      await response.body?.cancel();
      return failure(
        502,
        mutation ? unknown : "The custody response was not JSON.",
        mutation,
      );
    }
    let text = await response.text();
    JSON.parse(text);
    // Preserve original JSON bytes: u64 event sequences and signed packages
    // must not be rounded by a JavaScript parse/stringify round trip. Only a
    // vault-scoped person's read is filtered, and it fails closed on
    // numbers JavaScript would round.
    if (!mutation) {
      try {
        text = await scopeResponse(principal, config, path, text);
      } catch (error) {
        if (error instanceof AuthError) return failure(error.status, error.message);
        return failure(502, "This record could not be narrowed to your vault scope.");
      }
    }
    return new Response(text, {
      status: response.status,
      headers: {
        ...responseHeaders,
        ...(path === "export"
          ? {
              "Content-Disposition":
                'attachment; filename="oic-local-custody-export.json"',
            }
          : {}),
      },
    });
  } catch {
    return failure(
      502,
      mutation ? unknown : "The local custody service is unavailable.",
      mutation,
    );
  }
}
