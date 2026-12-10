/**
 * Policy drafts: restricted-schema validation, before/after diff and
 * explanatory simulation for RFC 004 S18/S19.
 *
 * Use: read the active `PolicyBundle` from the custody catalog, copy it into a
 * draft, edit rules, then call {@link validateDraft} (server and browser run
 * the same check), {@link diffPolicies} for the review, and
 * {@link simulate} against persisted intents. A draft never changes the
 * active policy; activation needs the administrative quorum outside this
 * console. Simulation mirrors `crates/policy-kernel` `match_rule`,
 * hard denials and per-rule limits; it is an explanation, not the kernel's
 * decision. Tests: `tests/models.test.ts` (diff, simulation, validation) and `tests/console-routes.test.ts` (draft routes).
 */

/** One policy rule, field-for-field as `PolicyRule` serializes. */
export type PolicyRule = {
  rule_id: string;
  vaults: string[];
  assets: string[];
  destinations: string[];
  purposes: string[];
  max_amount_per_operation: string;
  max_native_fee_per_operation: string;
  rolling_limits: ExposureLimit[];
  required_approvals: number;
  /** More approvals above each amount in base units; absent when none. */
  approval_tiers?: { above_base_units: string; required_approvals: number }[];
  approval_roles: string[];
  exclude_proposer: boolean;
  operating_window: [number, number] | null;
  /** Vault risk tiers the rule may match; absent or empty matches every tier. */
  vault_tiers?: string[];
  /** Rolling budgets on native network fees; absent when none. */
  rolling_native_fee_limits?: ExposureLimit[];
  /** 16-byte AAGUIDs as `0x` hex that approvers' passkeys must carry; absent when none. */
  allowed_authenticator_aaguids?: string[];
  /** Credential ID of an automated co-signer every match needs; absent when none. */
  cosigner?: string;
};

/** One rolling window limit, as `ExposureLimit` serializes. */
export type ExposureLimit = { window_seconds: number; max_outflow_base_units: string };

/** Approvals a rule needs for `amount`: the largest of the base count and
 * every tier the amount is strictly above, as the kernel's
 * `required_approvals_for`. */
export function approvalsFor(rule: Pick<PolicyRule, "required_approvals" | "approval_tiers">, amount: bigint): number {
  return (rule.approval_tiers ?? [])
    .filter((tier) => amount > BigInt(tier.above_base_units))
    .reduce((most, tier) => Math.max(most, tier.required_approvals), rule.required_approvals);
}

/** The editable part of a `PolicyBundle`; identity and signatures stay with the active version. */
export type PolicyContent = {
  rules: PolicyRule[];
  denied_destinations: string[];
  denied_assets: string[];
  max_evidence_age_seconds: number;
};

/** An active, administratively signed policy as the catalog returns it. */
export type ActivePolicy = PolicyContent & {
  policy_id: string;
  policy_epoch: number;
  activation_epoch: number;
  institution_id: string;
  environment_id: string;
  allowlist_version: number;
  administrative_signatures: { credential_id: string }[];
};

/** Catalog identifiers a draft may reference. */
export type PolicyContext = {
  vaults: string[];
  assets: string[];
  destinations: string[];
};

const PURPOSES = ["settlement", "treasury", "payroll", "fees", "internal", "other"];
const ROLES = ["treasury_approver", "security_approver", "administrator", "automated"];
const U128_MAX = 340282366920938463463374607431768211455n;
const SECONDS_PER_DAY = 86400;

const isAmount = (value: unknown): value is string =>
  typeof value === "string" &&
  /^(0|[1-9][0-9]{0,38})$/.test(value) &&
  BigInt(value) <= U128_MAX;
const VAULT_TIERS = ["operating", "treasury", "reserve"];
// The optional rule fields Rust omits when empty; drafts keep them as they are.
const OPTIONAL_RULE_KEYS = [
  "approval_tiers",
  "vault_tiers",
  "rolling_native_fee_limits",
  "allowed_authenticator_aaguids",
  "cosigner",
];
const isLimitList = (value: unknown): value is ExposureLimit[] =>
  Array.isArray(value) &&
  value.length <= 8 &&
  value.every(
    (limit) =>
      limit &&
      typeof limit === "object" &&
      Object.keys(limit).length === 2 &&
      Number.isSafeInteger((limit as Record<string, unknown>).window_seconds) &&
      ((limit as Record<string, number>).window_seconds as number) > 0 &&
      isAmount((limit as Record<string, unknown>).max_outflow_base_units),
  );
const isIdList = (value: unknown): value is string[] =>
  Array.isArray(value) &&
  value.length <= 64 &&
  new Set(value).size === value.length &&
  value.every(
    (item) => typeof item === "string" && /^[A-Za-z0-9._:-]{1,128}$/.test(item),
  );

/**
 * Check a draft against the restricted schema and the catalog.
 * Returns a list of field-level errors (empty when valid). Syntax errors
 * (wrong types, unknown keys) and semantic errors (unknown vault, duplicate
 * rule ID, a zero-approval rule without the automated role) are both reported.
 */
export function validateDraft(
  value: unknown,
  context: PolicyContext,
): string[] {
  const errors: string[] = [];
  if (!value || typeof value !== "object" || Array.isArray(value))
    return ["The draft must be a JSON object."];
  const draft = value as Record<string, unknown>;
  const keys = [
    "rules",
    "denied_destinations",
    "denied_assets",
    "max_evidence_age_seconds",
  ];
  for (const key of Object.keys(draft))
    if (!keys.includes(key)) errors.push(`Unknown field ${key}.`);
  for (const key of keys)
    if (!(key in draft)) errors.push(`Missing field ${key}.`);
  if (
    !Number.isSafeInteger(draft.max_evidence_age_seconds) ||
    (draft.max_evidence_age_seconds as number) < 1 ||
    (draft.max_evidence_age_seconds as number) > SECONDS_PER_DAY
  )
    errors.push("max_evidence_age_seconds must be 1 to 86400.");
  for (const key of ["denied_destinations", "denied_assets"] as const) {
    if (!isIdList(draft[key])) errors.push(`${key} must be a list of IDs.`);
  }
  if (isIdList(draft.denied_assets))
    for (const id of draft.denied_assets)
      if (!context.assets.includes(id))
        errors.push(`denied_assets: unknown asset ${id}.`);
  if (isIdList(draft.denied_destinations))
    for (const id of draft.denied_destinations)
      if (!context.destinations.includes(id))
        errors.push(`denied_destinations: unknown destination ${id}.`);
  if (!Array.isArray(draft.rules) || !draft.rules.length || draft.rules.length > 64)
    return [...errors, "rules must contain 1 to 64 rules."];
  const ids = new Set<string>();
  draft.rules.forEach((candidate, index) => {
    const at = `rules[${index}]`;
    if (!candidate || typeof candidate !== "object" || Array.isArray(candidate)) {
      errors.push(`${at} must be an object.`);
      return;
    }
    const rule = candidate as Record<string, unknown>;
    const ruleKeys = [
      "rule_id",
      "vaults",
      "assets",
      "destinations",
      "purposes",
      "max_amount_per_operation",
      "max_native_fee_per_operation",
      "rolling_limits",
      "required_approvals",
      "approval_roles",
      "exclude_proposer",
      "operating_window",
    ];
    for (const key of Object.keys(rule))
      if (!ruleKeys.includes(key) && !OPTIONAL_RULE_KEYS.includes(key)) errors.push(`${at}: unknown field ${key}.`);
    if (
      "vault_tiers" in rule &&
      !(isIdList(rule.vault_tiers) && rule.vault_tiers.every((tier) => VAULT_TIERS.includes(tier)))
    )
      errors.push(`${at}.vault_tiers must list distinct tiers from operating, treasury, reserve.`);
    if ("rolling_native_fee_limits" in rule && !isLimitList(rule.rolling_native_fee_limits))
      errors.push(`${at}.rolling_native_fee_limits must be up to 8 {window_seconds, max_outflow_base_units}.`);
    if (
      "allowed_authenticator_aaguids" in rule &&
      !(
        Array.isArray(rule.allowed_authenticator_aaguids) &&
        rule.allowed_authenticator_aaguids.length <= 64 &&
        new Set(rule.allowed_authenticator_aaguids).size === rule.allowed_authenticator_aaguids.length &&
        rule.allowed_authenticator_aaguids.every((id) => typeof id === "string" && /^0x[0-9a-f]{32}$/.test(id))
      )
    )
      errors.push(`${at}.allowed_authenticator_aaguids must be distinct 16-byte 0x-hex AAGUIDs.`);
    if ("cosigner" in rule && !isIdList([rule.cosigner]))
      errors.push(`${at}.cosigner must be a credential ID.`);
    if (
      "approval_tiers" in rule &&
      (!Array.isArray(rule.approval_tiers) ||
        rule.approval_tiers.length > 8 ||
        !rule.approval_tiers.every((tier) => {
          const t = tier as Record<string, unknown>;
          return (
            t &&
            typeof t === "object" &&
            Object.keys(t).length === 2 &&
            isAmount(t.above_base_units) &&
            Number.isSafeInteger(t.required_approvals) &&
            (t.required_approvals as number) >= 1 &&
            (t.required_approvals as number) <= 255
          );
        }))
    )
      errors.push(`${at}.approval_tiers must be up to 8 {above_base_units, required_approvals 1 to 255}.`);
    for (const key of ruleKeys)
      if (!(key in rule)) errors.push(`${at}: missing field ${key}.`);
    if (typeof rule.rule_id !== "string" || !/^[A-Za-z0-9._-]{1,64}$/.test(rule.rule_id))
      errors.push(`${at}.rule_id must be 1 to 64 letters, digits, dot, underscore or hyphen.`);
    else if (ids.has(rule.rule_id)) errors.push(`${at}.rule_id ${rule.rule_id} is duplicated.`);
    else ids.add(rule.rule_id);
    for (const [key, known] of [
      ["vaults", context.vaults],
      ["assets", context.assets],
      ["destinations", context.destinations],
      ["purposes", PURPOSES],
      ["approval_roles", ROLES],
    ] as const) {
      if (!isIdList(rule[key])) errors.push(`${at}.${key} must be a list of IDs.`);
      else
        for (const id of rule[key] as string[])
          if (!known.includes(id)) errors.push(`${at}.${key}: unknown ${id}.`);
    }
    for (const key of ["max_amount_per_operation", "max_native_fee_per_operation"])
      if (!isAmount(rule[key]))
        errors.push(`${at}.${key} must be a decimal base-unit integer string.`);
    if (
      !Number.isSafeInteger(rule.required_approvals) ||
      (rule.required_approvals as number) < 0 ||
      (rule.required_approvals as number) > 255
    )
      errors.push(`${at}.required_approvals must be 0 to 255.`);
    else if (
      rule.required_approvals === 0 &&
      !(Array.isArray(rule.approval_roles) && rule.approval_roles.includes("automated"))
    )
      errors.push(
        `${at}: zero required approvals is denied unless approval_roles includes automated.`,
      );
    if (typeof rule.exclude_proposer !== "boolean")
      errors.push(`${at}.exclude_proposer must be true or false.`);
    if (rule.operating_window !== null) {
      const w = rule.operating_window;
      if (
        !Array.isArray(w) ||
        w.length !== 2 ||
        !w.every((s) => Number.isSafeInteger(s) && s >= 0 && s <= SECONDS_PER_DAY) ||
        w[0] === w[1] ||
        w[0] >= SECONDS_PER_DAY
      )
        errors.push(`${at}.operating_window must be null or [start, end) seconds of day UTC.`);
    }
    if (!isLimitList(rule.rolling_limits))
      errors.push(
        `${at}.rolling_limits must be up to 8 {window_seconds, max_outflow_base_units}.`,
      );
  });
  return errors;
}

/** Copy the editable content out of an active policy. */
export function contentOf(policy: PolicyContent): PolicyContent {
  return {
    rules: structuredClone(policy.rules),
    denied_destinations: [...policy.denied_destinations],
    denied_assets: [...policy.denied_assets],
    max_evidence_age_seconds: policy.max_evidence_age_seconds,
  };
}

/** One changed field in the before/after review. `expands` marks privilege expansion. */
export type PolicyChange = {
  scope: string;
  field: string;
  before: string;
  after: string;
  expands: boolean;
};

const show = (value: unknown) =>
  value === null
    ? "none"
    : Array.isArray(value)
      ? value.length
        ? value.map((item) => (typeof item === "object" ? JSON.stringify(item) : String(item))).join(", ")
        : "any (empty list)"
      : String(value);

// A list scope widens when it becomes empty (matches everything) or gains an
// entry while non-empty.
function listExpands(before: string[], after: string[]) {
  if (!after.length) return before.length > 0;
  if (!before.length) return false;
  return after.some((item) => !before.includes(item));
}

// Rolling limits widen when a window disappears or its ceiling rises.
function limitsExpand(before: ExposureLimit[], after: ExposureLimit[]) {
  const limits = new Map(before.map((l) => [l.window_seconds, BigInt(l.max_outflow_base_units)]));
  return (
    [...limits.keys()].some((w) => !after.some((l) => l.window_seconds === w)) ||
    after.some((l) => {
      const was = limits.get(l.window_seconds);
      return was !== undefined && BigInt(l.max_outflow_base_units) > was;
    })
  );
}

/**
 * Field-level before/after changes between two policy contents, matched by
 * rule ID. Marks as expanding: a wider rule scope or tier list, a higher
 * amount, fee or rolling limit (asset or native fee), fewer required
 * approvals, dropping proposer exclusion, removing an operating window or
 * rolling limit, a wider authenticator allowlist, removing or replacing the
 * co-signer, removing a hard denial, adding a rule, and a longer evidence age.
 */
export function diffPolicies(
  before: PolicyContent,
  after: PolicyContent,
): PolicyChange[] {
  const changes: PolicyChange[] = [];
  const push = (
    scope: string,
    field: string,
    a: unknown,
    b: unknown,
    expands: boolean,
  ) => {
    if (JSON.stringify(a) !== JSON.stringify(b))
      changes.push({ scope, field, before: show(a), after: show(b), expands });
  };
  push(
    "Policy",
    "max_evidence_age_seconds",
    before.max_evidence_age_seconds,
    after.max_evidence_age_seconds,
    after.max_evidence_age_seconds > before.max_evidence_age_seconds,
  );
  for (const key of ["denied_destinations", "denied_assets"] as const)
    push(
      "Hard denials",
      key,
      before[key],
      after[key],
      before[key].some((id) => !after[key].includes(id)),
    );
  const prior = new Map(before.rules.map((rule) => [rule.rule_id, rule]));
  const next = new Map(after.rules.map((rule) => [rule.rule_id, rule]));
  const order = (rules: PolicyRule[]) => rules.map((rule) => rule.rule_id);
  if (
    JSON.stringify(order(before.rules).filter((id) => next.has(id))) !==
    JSON.stringify(order(after.rules).filter((id) => prior.has(id)))
  )
    push("Policy", "rule order (first match wins)", order(before.rules), order(after.rules), true);
  for (const rule of before.rules)
    if (!next.has(rule.rule_id))
      changes.push({
        scope: `Rule ${rule.rule_id}`,
        field: "rule",
        before: "present",
        after: "removed",
        expands: false,
      });
  for (const rule of after.rules) {
    const old = prior.get(rule.rule_id);
    const scope = `Rule ${rule.rule_id}`;
    if (!old) {
      changes.push({ scope, field: "rule", before: "absent", after: "added", expands: true });
      continue;
    }
    for (const key of ["vaults", "assets", "destinations", "purposes"] as const)
      push(scope, key, old[key], rule[key], listExpands(old[key], rule[key]));
    for (const key of ["max_amount_per_operation", "max_native_fee_per_operation"] as const)
      push(scope, key, old[key], rule[key], BigInt(rule[key]) > BigInt(old[key]));
    push(scope, "required_approvals", old.required_approvals, rule.required_approvals, rule.required_approvals < old.required_approvals);
    // Tiers widen when any amount needs fewer approvals afterwards; the
    // requirement only steps up just above a threshold, so checking zero and
    // one unit above each old or new threshold covers every amount.
    const points = [0n, ...[...(old.approval_tiers ?? []), ...(rule.approval_tiers ?? [])].map((t) => BigInt(t.above_base_units) + 1n)];
    push(
      scope,
      "approval_tiers",
      old.approval_tiers ?? [],
      rule.approval_tiers ?? [],
      points.some((amount) => approvalsFor(rule, amount) < approvalsFor(old, amount)),
    );
    push(scope, "approval_roles", old.approval_roles, rule.approval_roles, rule.approval_roles.some((r) => !old.approval_roles.includes(r)));
    push(scope, "exclude_proposer", old.exclude_proposer, rule.exclude_proposer, old.exclude_proposer && !rule.exclude_proposer);
    push(scope, "operating_window", old.operating_window, rule.operating_window, old.operating_window !== null && rule.operating_window === null);
    for (const key of ["rolling_limits", "rolling_native_fee_limits"] as const)
      push(scope, key, old[key] ?? [], rule[key] ?? [], limitsExpand(old[key] ?? [], rule[key] ?? []));
    push(scope, "vault_tiers", old.vault_tiers ?? [], rule.vault_tiers ?? [], listExpands(old.vault_tiers ?? [], rule.vault_tiers ?? []));
    push(
      scope,
      "allowed_authenticator_aaguids",
      old.allowed_authenticator_aaguids ?? [],
      rule.allowed_authenticator_aaguids ?? [],
      listExpands(old.allowed_authenticator_aaguids ?? [], rule.allowed_authenticator_aaguids ?? []),
    );
    push(scope, "cosigner", old.cosigner ?? null, rule.cosigner ?? null, old.cosigner !== undefined && old.cosigner !== rule.cosigner);
  }
  return changes;
}

/** The facts of one persisted intent that policy evaluation reads. */
export type SimulatedIntent = {
  intent_id: string;
  external_reference: string;
  vault_id: string;
  asset_id: string;
  destination_id: string;
  purpose: string;
  amount_base_units: string;
  max_network_fee_base_units: string;
  created_at: number;
};

/** The outcome one policy gives one intent. */
export type SimulatedOutcome =
  | { decision: "deny"; reasons: string[]; rule_id: string | null }
  | {
      decision: "requires_approvals";
      rule_id: string;
      required_approvals: number;
      /** Rolling limits, vault tiers and co-signers need live data and are not simulated. */
      unchecked: string[];
    };

/**
 * Evaluate one intent against one policy the way the kernel orders it:
 * hard denials, then the first rule whose vault/asset/destination/purpose
 * scope matches, then that rule's amount, fee and operating window (judged
 * at the intent's creation time). The approvals it requires include the
 * rule's `approval_tiers` for the intent's amount. Rolling limits, vault
 * tiers and the co-signer are listed as unchecked.
 */
export function evaluateIntent(
  policy: PolicyContent,
  intent: SimulatedIntent,
): SimulatedOutcome {
  const hard: string[] = [];
  if (policy.denied_destinations.includes(intent.destination_id)) hard.push("DeniedDestination");
  if (policy.denied_assets.includes(intent.asset_id)) hard.push("DeniedAsset");
  if (hard.length) return { decision: "deny", reasons: hard, rule_id: null };
  const matches = (list: string[], value: string) => !list.length || list.includes(value);
  let purposeBlocked = false;
  const rule = policy.rules.find((r) => {
    if (!(matches(r.vaults, intent.vault_id) && matches(r.assets, intent.asset_id) && matches(r.destinations, intent.destination_id)))
      return false;
    if (matches(r.purposes, intent.purpose)) return true;
    purposeBlocked = true;
    return false;
  });
  if (!rule)
    return {
      decision: "deny",
      reasons: purposeBlocked ? ["NoMatchingRule", "PurposeNotPermitted"] : ["NoMatchingRule"],
      rule_id: null,
    };
  const reasons: string[] = [];
  if (BigInt(intent.amount_base_units) > BigInt(rule.max_amount_per_operation)) reasons.push("AmountExceedsRule");
  if (BigInt(intent.max_network_fee_base_units) > BigInt(rule.max_native_fee_per_operation)) reasons.push("FeeExceedsRule");
  if (rule.operating_window) {
    const [start, end] = rule.operating_window;
    const sod = intent.created_at % SECONDS_PER_DAY;
    const inside = start < end ? start <= sod && sod < end : sod >= start || sod < end;
    if (!inside) reasons.push("OutsideOperatingWindow");
  }
  if (rule.required_approvals === 0 && !rule.approval_roles.includes("automated"))
    reasons.push("AutomatedApprovalNotPermitted");
  if (reasons.length) return { decision: "deny", reasons, rule_id: rule.rule_id };
  return {
    decision: "requires_approvals",
    rule_id: rule.rule_id,
    required_approvals: approvalsFor(rule, BigInt(intent.amount_base_units)),
    unchecked: [
      ...rule.rolling_limits.map((l) => `rolling limit ${l.window_seconds}s`),
      ...(rule.rolling_native_fee_limits ?? []).map((l) => `rolling fee limit ${l.window_seconds}s`),
      ...(rule.vault_tiers?.length ? ["vault tiers"] : []),
      ...(rule.cosigner ? [`co-signer ${rule.cosigner}`] : []),
    ],
  };
}

/** One intent's outcome under the active and the draft policy. */
export type SimulationRow = {
  intent: SimulatedIntent;
  active: SimulatedOutcome;
  draft: SimulatedOutcome;
  /** True when the draft would allow what the active policy denies, or require fewer approvals. */
  loosens: boolean;
  changed: boolean;
};

const describe = (outcome: SimulatedOutcome) =>
  outcome.decision === "deny"
    ? `deny:${outcome.reasons.join(",")}`
    : `approve:${outcome.rule_id}:${outcome.required_approvals}`;

/** Run {@link evaluateIntent} for every intent under both policies. */
export function simulate(
  active: PolicyContent,
  draft: PolicyContent,
  intents: SimulatedIntent[],
): SimulationRow[] {
  return intents.map((intent) => {
    const a = evaluateIntent(active, intent);
    const d = evaluateIntent(draft, intent);
    const loosens =
      d.decision === "requires_approvals" &&
      (a.decision === "deny" || d.required_approvals < (a as { required_approvals: number }).required_approvals);
    return { intent, active: a, draft: d, loosens, changed: describe(a) !== describe(d) };
  });
}
