/**
 * Per-scope freshness thresholds (RFC 004 §9 "Freshness").
 *
 * A scope is a data kind (`checkpoint`, `index`, `events`) and, optionally, a
 * chain profile. Use: load the saved policy from `GET /console-api/v1/freshness`
 * (security administrators change it with `PUT`), then call
 * {@link freshnessOf} with the evidence time. Stale values keep their
 * last-known number but must be labelled stale and never shown as live
 * spendable funds. Tests: `tests/models.test.ts`.
 */

/** The data kinds with a freshness threshold. */
export const freshnessKinds = ["checkpoint", "index", "events"] as const;
/** One of {@link freshnessKinds}. */
export type FreshnessKind = (typeof freshnessKinds)[number];

/** Display name of each kind. */
export const freshnessLabels: Record<FreshnessKind, string> = {
  checkpoint: "Reconciliation checkpoint",
  index: "Chain index and balances",
  events: "Lifecycle event feed",
};

/** Default thresholds, in seconds, plus optional per-chain-profile overrides. */
export type FreshnessPolicy = {
  defaults: Record<FreshnessKind, number>;
  profiles: Record<string, Partial<Record<FreshnessKind, number>>>;
};

/** Thresholds used until a security administrator saves others. */
export const defaultFreshness: FreshnessPolicy = {
  defaults: { checkpoint: 120, index: 120, events: 300 },
  profiles: {},
};

/** Freshness verdict for one value. */
export type Freshness = {
  age_seconds: number;
  threshold_seconds: number;
  stale: boolean;
};

/**
 * Judge evidence observed at `at` (Unix seconds) against the threshold for
 * `kind` on `profile` (falling back to the default). Evidence from the
 * future is treated as age 0, never as fresher than now.
 */
export function freshnessOf(
  policy: FreshnessPolicy,
  kind: FreshnessKind,
  profile: string | null,
  at: number,
  now: number,
): Freshness {
  const threshold =
    (profile && policy.profiles[profile]?.[kind]) || policy.defaults[kind];
  const age = Math.max(0, now - at);
  return { age_seconds: age, threshold_seconds: threshold, stale: age > threshold };
}

/**
 * Validate a policy from a request body: every default kind present, each
 * threshold an integer from 10 to 86400 seconds, up to 32 profile overrides
 * with known kinds only. Returns error messages; empty means valid.
 */
export function validateFreshness(value: unknown): string[] {
  const errors: string[] = [];
  const ok = (n: unknown) =>
    Number.isSafeInteger(n) && (n as number) >= 10 && (n as number) <= 86400;
  if (!value || typeof value !== "object" || Array.isArray(value))
    return ["The freshness policy must be an object."];
  const v = value as Record<string, unknown>;
  if (Object.keys(v).sort().join() !== "defaults,profiles")
    return ["Provide exactly defaults and profiles."];
  const d = v.defaults as Record<string, unknown> | null;
  if (!d || typeof d !== "object" || Object.keys(d).sort().join() !== [...freshnessKinds].sort().join())
    errors.push(`defaults needs exactly ${freshnessKinds.join(", ")}.`);
  else for (const kind of freshnessKinds) if (!ok(d[kind])) errors.push(`defaults.${kind} must be 10 to 86400 seconds.`);
  const p = v.profiles as Record<string, unknown> | null;
  if (!p || typeof p !== "object" || Array.isArray(p) || Object.keys(p).length > 32)
    errors.push("profiles must be an object with at most 32 chain profiles.");
  else
    for (const [profile, overrides] of Object.entries(p)) {
      if (!/^[A-Za-z0-9._-]{1,128}$/.test(profile)) errors.push(`Invalid chain profile ${profile}.`);
      if (!overrides || typeof overrides !== "object" || Array.isArray(overrides)) {
        errors.push(`profiles.${profile} must be an object.`);
        continue;
      }
      for (const [kind, seconds] of Object.entries(overrides)) {
        if (!freshnessKinds.includes(kind as FreshnessKind)) errors.push(`profiles.${profile}: unknown kind ${kind}.`);
        else if (!ok(seconds)) errors.push(`profiles.${profile}.${kind} must be 10 to 86400 seconds.`);
      }
    }
  return errors;
}
