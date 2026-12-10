/**
 * Super wallet (FROST Ed25519 user share) helpers shared by the browser
 * screens under `/wallet` and the custody bridge: the one authorization
 * gate, the wire types of the custody API's `/v1/users` routes, validators
 * for what those routes return, countdowns from `ready_at`, the `user.*`
 * delay events, and a small client for `/custody-api/v1/users/...`.
 *
 * Not audited; never use with real funds. Nothing here touches the user
 * share `a_u`: it lives only inside the WASM device
 * (`src/components/super-wallet/device.ts`). Tests:
 * `tests/super-wallet.test.ts`.
 */
import type { Principal } from "./auth";
import type { LifecycleEvent } from "./operations-model";

/**
 * The single authorization gate for super wallet user writes (enroll,
 * passkey, wallet, rotation, recovery, escrow, agent and delegation). The
 * custody bridge calls it before forwarding a write, and the screens use it
 * only to disable controls and say why.
 *
 * Only `security_admin` holds capability `superwallet.manage`
 * (`roles.ts`). Session relay (polling and answers) and the user's own
 * approval use `transfer.propose` instead. Escrow withdrawal and network
 * delegation also need a passkey step-up, which the bridge checks.
 * Verify: `npm test` in `apps/console` ("super wallet management").
 */
export function canManageSuperWallet(
  principal: Pick<Principal, "capabilities"> | null | undefined,
): boolean {
  return Boolean(
    principal?.capabilities.includes("superwallet.manage"),
  );
}

/** A super wallet root id: 64 lowercase hex characters. */
export function isRootId(value: unknown): value is string {
  return typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
}

/** The tabs of `/wallet`, in order; `""` is the Enroll tab at `/wallet`. */
export const WALLET_TABS = [
  { slug: "", label: "Enroll" },
  { slug: "approve", label: "Approve" },
  { slug: "rotate", label: "Rotate" },
  { slug: "backup", label: "Backup" },
  { slug: "escrow", label: "Escrow" },
  { slug: "agent", label: "Agent" },
] as const;
/** One tab slug of {@link WALLET_TABS}. */
export type WalletTab = (typeof WALLET_TABS)[number]["slug"];

/** The tab a `/wallet[/<tab>]` path names, or null for any other path. */
export function walletTab(pathname: string): WalletTab | null {
  const match = /^\/wallet(?:\/([a-z]+))?$/.exec(pathname);
  if (!match) return null;
  if (match[1] === undefined) return "";
  return WALLET_TABS.some((tab) => tab.slug && tab.slug === match[1])
    ? (match[1] as WalletTab)
    : null;
}

// ---------------------------------------------------------------------------
// Wire types (services/api/src/users.rs, user_share.rs `UserKeyView`)
// ---------------------------------------------------------------------------

/** A recovery waiting for its delay. */
export type PendingRecovery = { attempt: number; ready_at: number };
/** `UserKeyView`: everything public about one user's key. */
export type UserKeyView = {
  root_id: string;
  network_key_id: string;
  key_epoch: number;
  committee: string[];
  threshold: number;
  user_point: string;
  address_key: string;
  network_delegated: boolean;
  escrow: {
    holder: string;
    delay_seconds: number;
    escrow_point: string;
    next_attempt: number;
    pending: PendingRecovery | null;
  } | null;
  backup: {
    factor: string;
    exit: { primary_delay_seconds: number; backup_delay_seconds: number };
    backup_point: string;
    next_attempt: number;
    pending: PendingRecovery | null;
  } | null;
  agent: {
    capability: { networks: string[]; max_sessions: number };
    revoked: boolean;
  } | null;
  pending_rotation: { new_user_point: string; ready_at: number } | null;
  key_holders: { holder: string; powers: string[] }[];
};
/** `EnrolledUser` (`POST /v1/users`, `GET /v1/users/{root}`). */
export type EnrolledUser = {
  root_id: string;
  participant_id: string;
  network_key_id: string;
  view: UserKeyView;
  passkey: { public_key_sec1: string; rp_id: string; allowed_origins: string[] } | null;
  /** The user point in force when `passkey` was registered. The custody
   * API lets the current share replace the passkey once the point differs. */
  passkey_user_point?: string | null;
  validator_identities: Record<string, string>;
};

/** Whether the share changed (rotation or recovery) since the approval
 * passkey was registered, so the current share may replace it. */
export function canReplaceApprovalPasskey(user: EnrolledUser): boolean {
  return Boolean(user.passkey && user.passkey_user_point && user.passkey_user_point !== user.view.user_point);
}
/** `UserNetwork` (`GET /v1/user-networks/{key}`). */
export type UserNetwork = {
  network_key_id: string;
  committee: string[];
  threshold: number;
  validator_identities: Record<string, string>;
};
/** One element of `GET /v1/users/{root}/sessions`, with the step's kind
 * pulled out; `raw` is the element exactly as received, for the device. */
export type SessionStep = {
  session_id: string;
  kind: "open" | "release" | "abort";
  raw: Record<string, unknown>;
};

class ShapeError extends Error {}
const fail = (what: string): never => {
  throw new ShapeError(`The custody service returned an unreadable ${what}.`);
};
const isObj = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);
const nat = (v: unknown) => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
const pending = (v: unknown, what: string): PendingRecovery | null =>
  v === null || v === undefined
    ? null
    : isObj(v) && nat(v.attempt) && nat(v.ready_at)
      ? (v as PendingRecovery)
      : fail(what);

// Device JSON must reach the WASM device byte-for-byte equal in value, so
// refuse numbers a JavaScript parse would have rounded.
function safeNumbers(value: unknown, what: string): void {
  if (typeof value === "number" && !Number.isSafeInteger(value)) fail(what);
  if (value && typeof value === "object")
    Object.values(value).forEach((v) => safeNumbers(v, what));
}

/** Validate a `UserKeyView`; returns the same object (unknown fields kept,
 * so it can be passed back to the device unchanged). Throws otherwise. */
export function readView(value: unknown): UserKeyView {
  const what = "user key view";
  if (!isObj(value)) return fail(what);
  safeNumbers(value, what);
  const v = value;
  if (
    !isRootId(v.root_id) ||
    typeof v.network_key_id !== "string" ||
    !Array.isArray(v.committee) ||
    !v.committee.every((c) => typeof c === "string") ||
    !nat(v.threshold) ||
    typeof v.address_key !== "string" ||
    typeof v.user_point !== "string" ||
    typeof v.network_delegated !== "boolean" ||
    !Array.isArray(v.key_holders)
  )
    fail(what);
  if (v.escrow != null) {
    const e = v.escrow;
    if (!isObj(e) || typeof e.holder !== "string" || !nat(e.delay_seconds)) fail(what);
    pending((e as Record<string, unknown>).pending, what);
  }
  if (v.backup != null) {
    const b = v.backup;
    if (!isObj(b) || typeof b.factor !== "string" || !isObj(b.exit)) fail(what);
    pending((b as Record<string, unknown>).pending, what);
  }
  if (v.agent != null) {
    const a = v.agent;
    if (!isObj(a) || !isObj(a.capability) || typeof a.revoked !== "boolean") fail(what);
  }
  if (v.pending_rotation != null) {
    const p = v.pending_rotation;
    if (!isObj(p) || !nat(p.ready_at)) fail(what);
  }
  return {
    ...(v as unknown as UserKeyView),
    escrow: (v.escrow ?? null) as UserKeyView["escrow"],
    backup: (v.backup ?? null) as UserKeyView["backup"],
    agent: (v.agent ?? null) as UserKeyView["agent"],
    pending_rotation: (v.pending_rotation ?? null) as UserKeyView["pending_rotation"],
  };
}

/** Validate an `EnrolledUser`. */
export function readEnrolled(value: unknown): EnrolledUser {
  if (!isObj(value) || !isRootId(value.root_id) || typeof value.network_key_id !== "string")
    return fail("enrolled user");
  const identities = value.validator_identities ?? {};
  if (!isObj(identities)) return fail("enrolled user");
  return {
    ...(value as unknown as EnrolledUser),
    view: readView(value.view),
    passkey: (value.passkey ?? null) as EnrolledUser["passkey"],
    validator_identities: identities as Record<string, string>,
  };
}

/** Validate a `UserNetwork`. */
export function readNetwork(value: unknown): UserNetwork {
  if (
    !isObj(value) ||
    typeof value.network_key_id !== "string" ||
    !Array.isArray(value.committee) ||
    !nat(value.threshold) ||
    !isObj(value.validator_identities)
  )
    return fail("user network");
  return value as unknown as UserNetwork;
}

/**
 * Parse `GET /v1/users/{root}/sessions`: an array of
 * `{session_id, step}` where `step` is `{"open":{…}}`, `{"release":{…}}`
 * or `"abort"`. Throws on anything else, including a duplicated session or
 * a number JavaScript would round.
 */
export function parseSteps(value: unknown): SessionStep[] {
  const what = "session list";
  if (!Array.isArray(value)) return fail(what);
  safeNumbers(value, what);
  const seen = new Set<string>();
  return value.map((item) => {
    if (!isObj(item) || typeof item.session_id !== "string" || !item.session_id)
      return fail(what);
    if (seen.has(item.session_id)) return fail(what);
    seen.add(item.session_id);
    const step = item.step;
    let kind: SessionStep["kind"];
    if (step === "abort") kind = "abort";
    else if (isObj(step) && Object.keys(step).length === 1 && isObj(step.open)) {
      const o = step.open;
      if (!isObj(o.envelope) || !isObj(o.materials) || typeof o.statement !== "string")
        return fail(what);
      kind = "open";
    } else if (isObj(step) && Object.keys(step).length === 1 && isObj(step.release))
      kind = "release";
    else return fail(what);
    return { session_id: item.session_id, kind, raw: item };
  });
}

// ---------------------------------------------------------------------------
// Delays and countdowns
// ---------------------------------------------------------------------------

/** Whole seconds left until `readyAt` (Unix seconds) at `nowMs`; never negative. */
export function secondsUntil(readyAt: number, nowMs: number): number {
  return Math.max(0, Math.ceil(readyAt - nowMs / 1000));
}

/** A countdown such as "6d 23h", "23h 59m", "4m 05s" or "12s"; "0s" once due. */
export function formatCountdown(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  const r = s % 60;
  if (d) return `${d}d ${h}h`;
  if (h) return `${h}h ${m}m`;
  if (m) return `${m}m ${String(r).padStart(2, "0")}s`;
  return `${r}s`;
}

/** A configured delay in words: "24 hours", "7 days", "90 minutes";
 * whole days only from two days up, so the 24 h primary delay reads as hours. */
export function formatDelay(seconds: number): string {
  const unit = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`;
  if (seconds >= 2 * 86400 && seconds % 86400 === 0) return unit(seconds / 86400, "day");
  if (seconds > 0 && seconds % 3600 === 0) return unit(seconds / 3600, "hour");
  return unit(Math.round(seconds / 60), "minute");
}

/** The owner-delegated exit delays (crypto-provider `ExitAuthority::default`). */
export const PRIMARY_DELAY_SECONDS = 86_400;
export const BACKUP_DELAY_SECONDS = 7 * 86_400;
/** Smallest company escrow delay the validators accept. */
export const MIN_ESCROW_DELAY_SECONDS = 86_400;

/** The `user.*` delay event kinds in `GET /v1/events`. */
export const DELAY_EVENT_KINDS = [
  "user.rotation_pending",
  "user.rotation_cancelled",
  "user.rotation_completed",
  "user.backup_recovery_requested",
  "user.backup_recovery_cancelled",
  "user.backup_recovery_completed",
  "user.escrow_recovery_requested",
  "user.escrow_recovery_cancelled",
  "user.escrow_recovery_completed",
] as const;

/** A delay still running for one root, as the event log last reported it. */
export type RunningDelay = { attempt: number | null; ready_at: number; sequence: number };
/** Running delays by kind. */
export type RunningDelays = {
  rotation: RunningDelay | null;
  backup: RunningDelay | null;
  escrow: RunningDelay | null;
};

/**
 * Fold `user.*` events (any order) into the delays still running for
 * `root`: a pending or requested event starts one, a cancelled or completed
 * event for the same attempt ends it. Other kinds and roots are ignored;
 * a malformed `user.*` event for this root throws.
 */
export function runningDelays(events: LifecycleEvent[], root: string): RunningDelays {
  const out: RunningDelays = { rotation: null, backup: null, escrow: null };
  const sorted = [...events].sort((a, b) => a.sequence - b.sequence);
  for (const e of sorted) {
    const match = /^user\.(rotation|backup_recovery|escrow_recovery)_(pending|requested|cancelled|completed)$/.exec(e.kind);
    if (!match) continue;
    const f = e.fields;
    const eventRoot = typeof f.root_id === "string" ? f.root_id.replace(/^0x/, "").toLowerCase() : "";
    if (eventRoot !== root) continue;
    const attempt = f.attempt === null || f.attempt === undefined ? null : f.attempt;
    if ((attempt !== null && !nat(attempt)) || !nat(f.ready_at)) fail("user event");
    const kind = match[1] === "rotation" ? "rotation" : match[1] === "backup_recovery" ? "backup" : "escrow";
    const starts = match[2] === "pending" || match[2] === "requested";
    if (starts)
      out[kind] = { attempt: attempt as number | null, ready_at: f.ready_at as number, sequence: e.sequence };
    else if (out[kind] && out[kind]!.attempt === attempt) out[kind] = null;
  }
  return out;
}

/** The pending rotation and recoveries in `view` as {@link RunningDelays}
 * (sequence 0), so the view and the event log can be shown alike. */
export function viewDelays(view: UserKeyView): RunningDelays {
  const of = (p: PendingRecovery | null | undefined): RunningDelay | null =>
    p ? { attempt: p.attempt, ready_at: p.ready_at, sequence: 0 } : null;
  return {
    rotation: view.pending_rotation
      ? { attempt: null, ready_at: view.pending_rotation.ready_at, sequence: 0 }
      : null,
    backup: of(view.backup?.pending),
    escrow: of(view.escrow?.pending),
  };
}

/** "val-1, val-3 (2 of 3)": the co-signing validators of a session. */
export function cosigners(validators: string[], threshold: number, committee: number): string {
  return `${validators.join(", ")} (${threshold} of ${committee})`;
}

// ---------------------------------------------------------------------------
// Client for /custody-api/v1/users/...
// ---------------------------------------------------------------------------

/** A refused or unacknowledged super wallet request. `status` is null when
 * no reply arrived; `code` is the custody error code the bridge passed on. */
export class WalletRequestError extends Error {
  constructor(
    message: string,
    readonly status: number | null,
    readonly code: string | null,
    readonly outcomeUnknown: boolean,
  ) {
    super(message);
  }
}

/** Why a wallet screen cannot show data, for the shared state card. */
export type Unavailable = "forbidden" | "disconnected" | "no-desk" | "not-found" | "other";

/** Classify a request error into a screen state. */
export function unavailable(error: unknown): Unavailable {
  if (!(error instanceof WalletRequestError)) return "other";
  if (error.code === "UNSUPPORTED_CAPABILITY") return "no-desk";
  if (error.status === 403 || error.status === 401) return "forbidden";
  if (error.status === null || error.status === 502 || error.status === 503) return "disconnected";
  if (error.status === 404) return "not-found";
  return "other";
}

/**
 * Send one request through the custody bridge and return the parsed JSON
 * (which may be `null`: a session answer replies `null`). Throws
 * {@link WalletRequestError} on a non-2xx or missing reply. Never retry a
 * POST that threw with `outcomeUnknown`; reload the wallet first.
 */
export async function walletRequest(
  path: string,
  options: { method?: "GET" | "POST"; body?: unknown } = {},
): Promise<unknown> {
  const method = options.method ?? "GET";
  let response: Response;
  try {
    response = await fetch(`/custody-api/v1/${path}`, {
      method,
      headers: { "Content-Type": "application/json", "X-OIC-Console": "1" },
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
      cache: "no-store",
      signal: AbortSignal.timeout(35000),
    });
  } catch {
    throw new WalletRequestError(
      method === "POST"
        ? "The custody service did not acknowledge this request. Reload the wallet to see whether it took effect before repeating it."
        : "The local custody service did not answer.",
      null,
      null,
      method === "POST",
    );
  }
  const text = await response.text();
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    throw new WalletRequestError(
      "The custody response was not readable. Reload the wallet before acting.",
      response.status,
      null,
      method === "POST",
    );
  }
  if (!response.ok) {
    const body = isObj(value) ? value : {};
    throw new WalletRequestError(
      typeof body.error === "string" ? body.error : `Request not completed (${response.status}).`,
      response.status,
      typeof body.code === "string" ? body.code : null,
      body.outcome_unknown === true,
    );
  }
  return value;
}
