/**
 * The super wallet part of the custody bridge (`custody-server.ts`): which
 * `/custody-api/v1/users…` and `user-networks/…` paths are forwarded and
 * where, who may call each, and how their errors are reported.
 *
 * | Bridge path | Upstream | Who |
 * |---|---|---|
 * | GET users/{root}, GET user-networks/{key} | /v1/… | funds.read |
 * | GET users/{root}/sessions, POST users/{root}/sessions/{session} | /v1/… | transfer.propose (device relay and the user's own approval) |
 * | POST users, users/{root}/{passkeys, rotations[/complete,/cancel], network-delegation, recoveries[/cancel,/complete], escrow/requests[/cancel,/complete], escrow/withdraw, agent, agent/change} | /v1/… | {@link canManageSuperWallet} |
 * | POST users/{root}/wallet | /local/v1/users/{root}/wallet (local stack only) | {@link canManageSuperWallet} |
 *
 * `escrow/withdraw` and `network-delegation` also need `step_up` in the
 * body: a passkey assertion from the signed-in person for the challenge of
 * `POST /console-api/v1/super-wallet/{root}/step-up/{escrow-withdraw,network-delegation}`.
 * The bridge checks it, records `superwallet.step_up` in the console audit,
 * and forwards the body without `step_up`.
 *
 * Every route also needs unrestricted vault scope: the custody API answers
 * them for the whole institution. Root ids are 64 lowercase hex.
 * Not audited; never use with real funds. Tests: `tests/custody.test.ts`.
 */
import { AuthError, requireCapability, type Principal } from "./auth";
import { canManageSuperWallet } from "./super-wallet";

const ROOT = /^[0-9a-f]{64}$/;
const ID = /^[\x21-\x7e]{1,128}$/;
const WRITES = new Set([
  "passkeys",
  "rotations",
  "rotations/complete",
  "rotations/cancel",
  "network-delegation",
  "recoveries",
  "recoveries/cancel",
  "recoveries/complete",
  "escrow/requests",
  "escrow/requests/cancel",
  "escrow/requests/complete",
  "escrow/withdraw",
  "agent",
  "agent/change",
]);
// Escrow withdrawal and network delegation are permanent, so each needs a
// fresh passkey step-up from the signed-in person (see superWalletStepUp).
const STEP_UP: Record<string, string> = {
  "escrow/withdraw": "escrow-withdraw",
  "network-delegation": "network-delegation",
};

/** The step-up names that {@link stepUpAction} accepts, in route form. */
export const STEP_UP_ACTIONS = Object.values(STEP_UP);

/**
 * The `stepUp` action (`auth.ts`) that binds a passkey challenge to one
 * permanent write on one user: `superwallet:{root}:{name}`, where `name` is
 * one of {@link STEP_UP_ACTIONS}. The console route
 * `POST super-wallet/{root}/step-up/{name}` issues the challenge.
 */
export function stepUpAction(root: string, name: string): string {
  return `superwallet:${root}:${name}`;
}

/**
 * The step-up action a super wallet `method path` needs, or null. The
 * bridge requires `step_up` (a passkey assertion for this action) in the
 * body of such a write, checks it with `stepUp`, and forwards the body
 * without it.
 */
export function superWalletStepUp(path: string, method: string): string | null {
  const [, root, ...rest] = path.split("/");
  const name = STEP_UP[rest.join("/")];
  return method === "POST" && name && ROOT.test(root ?? "") ? stepUpAction(root, name) : null;
}

function decoded(segment: string | undefined): string | null {
  if (segment === undefined) return null;
  try {
    const id = decodeURIComponent(segment);
    return ID.test(id) && id !== "." && id !== ".." ? id : null;
  } catch {
    return null;
  }
}

/** Whether `path` (below `/custody-api/v1/`) is a super wallet path. */
export function isSuperWalletPath(path: string): boolean {
  return /^(users|user-networks)(\/|$)/.test(path);
}

/**
 * The upstream path for an allowlisted super wallet `method path`, or null
 * for any other super wallet path. Call only when {@link isSuperWalletPath}.
 */
export function superWalletUpstream(path: string, method: string): string | null {
  const parts = path.split("/");
  if (parts[0] === "user-networks") {
    const key = decoded(parts[1]);
    return method === "GET" && parts.length === 2 && key
      ? `/v1/user-networks/${encodeURIComponent(key)}`
      : null;
  }
  if (path === "users") return method === "POST" ? "/v1/users" : null;
  const [, root, ...rest] = parts;
  if (!ROOT.test(root ?? "")) return null;
  const action = rest.join("/");
  if (method === "GET")
    return action === "" || action === "sessions"
      ? `/v1/users/${root}${action ? `/${action}` : ""}`
      : null;
  if (method !== "POST") return null;
  if (action === "wallet") return `/local/v1/users/${root}/wallet`;
  if (WRITES.has(action)) return `/v1/users/${root}/${action}`;
  if (rest.length === 2 && rest[0] === "sessions") {
    const session = decoded(rest[1]);
    return session ? `/v1/users/${root}/sessions/${encodeURIComponent(session)}` : null;
  }
  return null;
}

/**
 * Throw AuthError(403) unless `principal` may call this allowlisted super
 * wallet route (see the table above). The passkey step-up for the two
 * permanent writes is checked later, with the body
 * ({@link superWalletStepUp}).
 */
export function authorizeSuperWallet(principal: Principal, path: string, method: string) {
  const action = path.split("/").slice(2).join("/");
  const relay = action === "sessions" || action.startsWith("sessions/");
  if (relay) requireCapability(principal, "transfer.propose");
  else if (method === "GET") requireCapability(principal, "funds.read");
  else if (!canManageSuperWallet(principal))
    throw new AuthError(
      403,
      "Your roles do not include super wallet management (superwallet.manage). Nothing was sent.",
    );
  if (!principal.vaults.includes("*"))
    throw new AuthError(
      403,
      "Super wallets span every vault, and your access is limited to specific vaults.",
    );
}

// Codes after which a refused write certainly did not change the user.
const MEANING: Record<string, string> = {
  UNSUPPORTED_CAPABILITY: "this custody service has no super wallet user desk",
  NOT_FOUND: "the custody service does not know this user or session",
  INVALID_REQUEST: "the request was invalid",
  INVALID_SIGNATURE: "a signature, proof or passkey assertion did not verify",
  SCOPE_MISMATCH: "the console's custody credential lacks the scope, or the object belongs to another user",
};

/**
 * The bridge's reply for a failed super wallet request: the custody error
 * code (never its detail text) with an authored meaning. A write refused
 * with one of the codes above did not happen; any other failed write has an
 * unknown outcome and says to reload before repeating it.
 */
export async function superWalletFailure(response: Response, mutation: boolean): Promise<Response> {
  let code: string | null = null;
  try {
    const raw = await response.text();
    const parsed: unknown = raw.length <= 4096 ? JSON.parse(raw) : null;
    const claimed = (parsed as { code?: unknown } | null)?.code;
    if (typeof claimed === "string" && /^[A-Z0-9_]{1,64}$/.test(claimed)) code = claimed;
  } catch {
    // Unreadable body: report without a code.
  }
  const meaning = code ? MEANING[code] : undefined;
  const known = Boolean(meaning) && response.status >= 400 && response.status < 500;
  const named = code ? `The custody service reported ${code}${meaning ? `: ${meaning}` : ""}.` : "";
  const error = !mutation
    ? `${named || `The custody service could not return this record (${response.status}).`}`
    : known
      ? `${named} Nothing changed.`
      : `${named} The custody service did not confirm the outcome. Reload the wallet before repeating this action.`.trim();
  return Response.json(
    { error, code, outcome_unknown: mutation && !known },
    {
      status: response.status,
      headers: { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
    },
  );
}
