/**
 * Read models for the operational export (`GET /v1/export` through the
 * custody bridge): deposit addresses, observed movements, cases, workflows,
 * index cursors and the signed lifecycle event log, plus the views the
 * Receive panel, Operations, Case detail, transfer timeline and Activity
 * screens build from them.
 *
 * Use: `readExport(await custodyRequest("export"))`, then pass the result to
 * {@link receiveTargets}, {@link workflowView}, {@link collectCases},
 * {@link operationTimeline} or `events.ts`. Readers throw on any shape the
 * console does not understand, so screens pause rather than guess.
 * Tests: `tests/models.test.ts`.
 */
import type {
  CustodyIntentRecord,
  CustodyOperation,
  LocalCatalog,
} from "./custody-model";
import { lifecycleDisplay } from "./custody-model";
import { freshnessOf, type FreshnessPolicy } from "./freshness";

const fail = (): never => {
  throw new Error(
    "The custody export does not match the supported contract. Actions are paused.",
  );
};
const obj = (v: unknown): Record<string, unknown> =>
  v && typeof v === "object" && !Array.isArray(v)
    ? (v as Record<string, unknown>)
    : fail();
const str = (v: unknown): string => (typeof v === "string" ? v : fail());
const optStr = (v: unknown): string | null => (v === null ? null : str(v));
const int = (v: unknown): number =>
  typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : fail();
const amt = (v: unknown): string =>
  typeof v === "string" && /^(0|[1-9][0-9]{0,38})$/.test(v) ? v : fail();
const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : fail());
/** Externally tagged serde enum: a bare string or a one-key object. */
const tag = (v: unknown): { tag: string; value: Record<string, unknown> } => {
  if (typeof v === "string") return { tag: v, value: {} };
  const o = obj(v);
  const keys = Object.keys(o);
  if (keys.length !== 1) fail();
  return { tag: keys[0], value: o[keys[0]] === null ? {} : obj(o[keys[0]]) };
};

/** A monitored receiving address and its activation evidence. */
export type DepositAddress = {
  deposit_address_id: string;
  vault_id: string;
  chain_wallet_id: string | null;
  chain_profile_id: string;
  network_id: string;
  address_display: string;
  custody: "controlled" | "watch_only";
  state: string;
  supported_assets: string[];
  routing_reference: string | null;
  retired_at: number | null;
  dust_threshold: string;
  /** Each activation evidence item: who committed it and when. */
  activation: { item: string; actor: string; committed_at: number }[];
};
/** One inbound or outbound effect the reconciler observed. */
export type Movement = {
  movement_id: string;
  chain_profile_id: string;
  network_id: string;
  deposit_address_id: string | null;
  chain_wallet_id: string | null;
  direction: string;
  asset_id: string | null;
  amount_base_units: string;
  counterparty: string;
  tx_id: string;
  acceptance: "observed" | "accepted" | "quarantined" | "reversed";
  canonicality: string;
  operation_family_id: string | null;
  observed_at: number;
  updated_at: number;
  observed_height: number;
};
/** A reconciler case (`DepositCase`). */
export type BackendCase = {
  case_id: string;
  kind: string;
  severity: string;
  chain_profile_id: string;
  movement_id: string | null;
  checkpoint_id: string | null;
  workflow_id: string | null;
  chain_wallet_id: string | null;
  asset_id: string | null;
  amount_base_units: string | null;
  detail: string;
  owner: string;
  state: { tag: string; value: Record<string, unknown> };
  opened_at: number;
};
/** One step of a {@link Workflow}; `depends_on` lists earlier step indexes. */
export type WorkflowStep = {
  step_index: number;
  purpose: string;
  chain_wallet_id: string;
  asset_id: string;
  amount_base_units: string;
  destination_id: string;
  destination_version: number;
  depends_on: number[];
  intent_id: string | null;
  operation_family_id: string | null;
  state: string;
  attempts: number;
  last_error: string | null;
};
/** An automated operational workflow (such as gas funding) and its spend
 * allowance. */
export type Workflow = {
  workflow_id: string;
  kind: string;
  trigger_id: string;
  trigger: { tag: string; value: Record<string, unknown> };
  vault_id: string;
  steps: WorkflowStep[];
  state: { tag: string; value: Record<string, unknown> };
  attempts: number;
  max_attempts: number;
  total_native_spent: string;
  max_native_spend: string;
  created_at: number;
  updated_at: number;
};
/** Chain index progress for one chain profile. */
export type Cursor = {
  chain_profile_id: string;
  network_id: string;
  last_scanned_height: number | null;
  finalized_height: number;
  monitored_addresses: number;
  updated_at: number;
};
/** One signed lifecycle event; signatures are carried, not verified here. */
export type LifecycleEvent = {
  sequence: number;
  event_id: string;
  at: number;
  kind: string;
  fields: Record<string, unknown>;
  signing_key_id: string;
};
/** The operational export as the bridge returns it. */
export type OperationsExport = {
  revision: number;
  deposits: DepositAddress[];
  movements: Movement[];
  cases: BackendCase[];
  workflows: Workflow[];
  cursors: Cursor[];
  backfills: { job_id: string; chain_profile_id: string; from_height: number; to_height: number; state: string }[];
  events: LifecycleEvent[];
  authority: { commit_sequence: number; authority_epoch: number; state_hash: string };
};

/** Validate one event (from `/v1/events` or the export) into its display shape. */
export function readEvent(value: unknown): LifecycleEvent {
  const e = obj(value);
  const body = obj(e.body);
  const kind = tag(body.kind);
  return {
    sequence: int(body.sequence),
    event_id: str(body.event_id),
    at: int(body.at),
    kind: kind.tag,
    fields: kind.value,
    signing_key_id: str(e.signing_key_id),
  };
}

/** Validate a whole `/v1/export` response. Throws on any unsupported shape. */
export function readExport(value: unknown): OperationsExport {
  const root = obj(value);
  if (root.schema_version !== 1) fail();
  const o = obj(root.operations);
  const auth = obj(obj(root.authority).body);
  return {
    revision: int(o.revision),
    deposits: Object.values(obj(o.enrollments)).map((raw) => {
      const e = obj(raw);
      const a = obj(e.address);
      const custody = str(a.custody);
      if (custody !== "controlled" && custody !== "watch_only") fail();
      return {
        deposit_address_id: str(a.deposit_address_id),
        vault_id: str(a.vault_id),
        chain_wallet_id: optStr(a.chain_wallet_id),
        chain_profile_id: str(a.chain_profile_id),
        network_id: str(a.network_id),
        address_display: str(a.address_display),
        custody: custody as DepositAddress["custody"],
        state: tag(a.state).tag,
        supported_assets: arr(a.supported_assets).map(str),
        routing_reference: a.routing_reference === null ? null : JSON.stringify(a.routing_reference),
        retired_at: a.retired_at === null ? null : int(a.retired_at),
        dust_threshold: amt(e.dust_threshold),
        activation:
          e.activation === null || e.activation === undefined
            ? []
            : Object.entries(obj(e.activation))
                .filter(([key]) => key !== "deposit_address_id")
                .map(([item, raw]) => {
                  const ev = obj(raw);
                  return { item, actor: str(ev.actor), committed_at: int(ev.committed_at) };
                }),
      };
    }),
    movements: Object.values(obj(o.movements)).map((raw) => {
      const m = obj(obj(raw).movement);
      const acceptance = str(m.acceptance);
      if (!["observed", "accepted", "quarantined", "reversed"].includes(acceptance)) fail();
      return {
        movement_id: str(m.movement_id),
        chain_profile_id: str(m.chain_profile_id),
        network_id: str(m.network_id),
        deposit_address_id: optStr(m.deposit_address_id),
        chain_wallet_id: optStr(m.chain_wallet_id),
        direction: str(m.direction),
        asset_id: optStr(m.asset_id),
        amount_base_units: amt(m.amount_base_units),
        counterparty: str(m.counterparty),
        tx_id: str(m.tx_id),
        acceptance: acceptance as Movement["acceptance"],
        canonicality: tag(m.canonicality).tag,
        operation_family_id: optStr(m.operation_family_id),
        observed_at: int(m.observed_at),
        updated_at: int(m.updated_at),
        observed_height: int(obj(m.observed_state).height),
      };
    }),
    cases: Object.values(obj(o.cases)).map((raw) => {
      const c = obj(raw);
      return {
        case_id: str(c.case_id),
        kind: str(c.kind),
        severity: str(c.severity),
        chain_profile_id: str(c.chain_profile_id),
        movement_id: optStr(c.movement_id),
        checkpoint_id: optStr(c.checkpoint_id),
        workflow_id: optStr(c.workflow_id),
        chain_wallet_id: optStr(c.chain_wallet_id),
        asset_id: optStr(c.asset_id),
        amount_base_units: c.amount_base_units === null ? null : amt(c.amount_base_units),
        detail: str(c.detail),
        owner: str(c.owner),
        state: tag(c.state),
        opened_at: int(c.opened_at),
      };
    }),
    workflows: Object.values(obj(o.workflows)).map((raw) => {
      const w = obj(raw);
      return {
        workflow_id: str(w.workflow_id),
        kind: str(w.kind),
        trigger_id: str(w.trigger_id),
        trigger: tag(w.trigger),
        vault_id: str(w.vault_id),
        steps: arr(w.steps).map((rawStep) => {
          const s = obj(rawStep);
          return {
            step_index: int(s.step_index),
            purpose: str(s.purpose),
            chain_wallet_id: str(s.chain_wallet_id),
            asset_id: str(s.asset_id),
            amount_base_units: amt(s.amount_base_units),
            destination_id: str(s.destination_id),
            destination_version: int(s.destination_version),
            depends_on: arr(s.depends_on).map(int),
            intent_id: optStr(s.intent_id),
            operation_family_id: optStr(s.operation_family_id),
            state: str(s.state),
            attempts: int(s.attempts),
            last_error: optStr(s.last_error),
          };
        }),
        state: tag(w.state),
        attempts: int(w.attempts),
        max_attempts: int(w.max_attempts),
        total_native_spent: amt(w.total_native_spent),
        max_native_spend: amt(w.max_native_spend),
        created_at: int(w.created_at),
        updated_at: int(w.updated_at),
      };
    }),
    cursors: Object.values(obj(o.cursors)).map((raw) => {
      const c = obj(raw);
      return {
        chain_profile_id: str(c.chain_profile_id),
        network_id: str(c.network_id),
        last_scanned_height: c.last_scanned_height === null ? null : int(c.last_scanned_height),
        finalized_height: int(c.finalized_height),
        monitored_addresses: int(c.monitored_addresses),
        updated_at: int(c.updated_at),
      };
    }),
    backfills: arr(o.backfills).map((raw) => {
      const b = obj(raw);
      return {
        job_id: str(b.job_id),
        chain_profile_id: str(b.chain_profile_id),
        from_height: int(b.from_height),
        to_height: int(b.to_height),
        state: tag(b.state).tag,
      };
    }),
    events: arr(o.events).map(readEvent),
    authority: {
      commit_sequence: int(auth.commit_sequence),
      authority_epoch: int(auth.authority_epoch),
      state_hash: str(auth.state_hash),
    },
  };
}

/** Receive-panel readiness for one address. Only `ready` may be shared as a controlled deposit address. */
export type ReceiveTarget = {
  deposit: DepositAddress;
  assets: { asset_id: string; symbol: string }[];
  ready: boolean;
  /** Every reason the address is not ready; empty when ready. */
  blockers: string[];
  monitoring: {
    cursor: Cursor | null;
    age_seconds: number | null;
    stale: boolean;
  };
};

/**
 * Decide, per enrolled address, whether the Receive panel may present it as a
 * ready controlled deposit address: controlled custody, active state, not
 * retired, every activation evidence item present, a monitoring cursor that
 * covers the profile and is fresh under `policy`. Watch-only, inactive or
 * unmonitored addresses are returned with their blockers, never as ready.
 */
export function receiveTargets(
  exported: OperationsExport,
  catalog: LocalCatalog,
  policy: FreshnessPolicy,
  now: number,
): ReceiveTarget[] {
  const required = [
    "public_key_agreement",
    "recovery_metadata",
    "monitoring_registration",
    "asset_network_configuration",
  ];
  return exported.deposits.map((deposit) => {
    const cursor =
      exported.cursors.find((c) => c.chain_profile_id === deposit.chain_profile_id) ?? null;
    const fresh = cursor
      ? freshnessOf(policy, "index", deposit.chain_profile_id, cursor.updated_at, now)
      : null;
    const blockers: string[] = [];
    if (deposit.custody !== "controlled")
      blockers.push("Watch-only: this institution cannot sign from it. Never share it as a deposit address.");
    if (deposit.state !== "active") blockers.push(`Address state is ${deposit.state}, not active.`);
    if (deposit.retired_at !== null) blockers.push("Address is retired.");
    for (const item of required)
      if (!deposit.activation.some((a) => a.item === item))
        blockers.push(`Missing activation evidence: ${item.replaceAll("_", " ")}.`);
    if (!cursor) blockers.push("No index cursor covers this chain profile; deposits would not be observed.");
    else if (cursor.monitored_addresses === 0) blockers.push("The index cursor monitors no addresses.");
    if (fresh?.stale)
      blockers.push(
        `Monitoring last scanned ${fresh.age_seconds}s before this read, beyond the ${fresh.threshold_seconds}s threshold.`,
      );
    return {
      deposit,
      assets: deposit.supported_assets.map((asset_id) => ({
        asset_id,
        symbol: catalog.assets.find((a) => a.asset_id === asset_id)?.symbol ?? asset_id,
      })),
      ready: blockers.length === 0,
      blockers,
      monitoring: {
        cursor,
        age_seconds: fresh?.age_seconds ?? null,
        stale: fresh?.stale ?? true,
      },
    };
  });
}

/** Operator-facing summary of one workflow (RFC 004 S14). */
export type WorkflowView = {
  status: "pending" | "running" | "paused" | "complete" | "exhausted" | "failed";
  tone: "neutral" | "attention" | "danger" | "success";
  label: string;
  reason: string | null;
  remaining_native: string;
  trigger: string;
  /** Steps whose dependencies are unmet, with the steps they wait on. */
  waiting: { step_index: number; on: number[] }[];
};

/** Summarize state, pause reason, remaining native allowance and dependency waits. */
export function workflowView(w: Workflow): WorkflowView {
  const spent = BigInt(w.total_native_spent);
  const cap = BigInt(w.max_native_spend);
  const remaining = (cap > spent ? cap - spent : 0n).toString();
  const waiting = w.steps
    .filter((s) => s.state === "blocked")
    .map((s) => ({
      step_index: s.step_index,
      on: s.depends_on.filter(
        (d) => w.steps.find((t) => t.step_index === d)?.state !== "settled",
      ),
    }));
  const trigger =
    w.trigger.tag === "manual"
      ? `Manual · ${String(w.trigger.value.external_reference)}`
      : `${w.trigger.tag.replaceAll("_", " ")}${w.trigger.value.movement_id ? ` · movement ${String(w.trigger.value.movement_id)}` : ""}`;
  const base = { remaining_native: remaining, trigger, waiting };
  switch (w.state.tag) {
    case "pending":
      return { ...base, status: "pending", tone: "neutral", label: "Pending", reason: null };
    case "running":
      return { ...base, status: "running", tone: "attention", label: "Running", reason: null };
    case "paused":
      return {
        ...base,
        status: "paused",
        tone: "attention",
        label: `Paused: ${String(w.state.value.reason).replaceAll("_", " ")}`,
        reason: String(w.state.value.detail),
      };
    case "complete":
      return { ...base, status: "complete", tone: "success", label: "Complete", reason: null };
    case "exhausted":
      return {
        ...base,
        status: "exhausted",
        tone: "danger",
        label: "Exhausted",
        reason: `Attempt or spend ceiling reached; case ${String(w.state.value.case_id)}.`,
      };
    default:
      return {
        ...base,
        status: "failed",
        tone: "danger",
        label: "Failed",
        reason: String(w.state.value.reason ?? "unknown"),
      };
  }
}

/** One stage of a transfer's progress, with when it happened and who reported it. */
export type TimelineStage = {
  state: string;
  label: string;
  at: number;
  source: string;
};

/**
 * Build a transfer's timeline from three independent sources: the
 * coordinator's issuance transitions, the broadcaster's attempts and chain
 * observation, and the reconciler's signed lifecycle events for the same
 * operation family. Ordered by time, then source order; duplicates of the
 * same state from different sources are both kept so disagreements show.
 */
export function operationTimeline(
  intent: CustodyIntentRecord,
  operation: CustodyOperation,
  events: LifecycleEvent[],
): TimelineStage[] {
  const label = (state: string) =>
    lifecycleDisplay[state as keyof typeof lifecycleDisplay]?.label ?? state;
  const stages: TimelineStage[] = [
    {
      state: "CREATED",
      label: "Intent created",
      at: intent.intent.created_at,
      source: `intent record · proposer ${intent.intent.proposer_credential_id}`,
    },
  ];
  for (const grant of intent.approvals)
    stages.push({
      state: "GRANT",
      label: `Signed grant recorded (${grant.body.approver_credential_id})`,
      at: grant.body.issued_at,
      source: "intent record · grant issued_at, signature not verified in the browser",
    });
  const op = operation as unknown as {
    issuance: null | { transitions?: { state: string; at: number }[] };
    submission: null | {
      attempts?: { attempt: number; started_at: number; outcome: unknown }[];
      last_observation?: unknown;
      updated_at?: number;
      lifecycle?: string;
    };
  };
  for (const t of op.issuance?.transitions ?? [])
    stages.push({ state: t.state, label: label(t.state), at: t.at, source: "coordinator operation log" });
  for (const attempt of op.submission?.attempts ?? []) {
    stages.push({
      state: "SUBMIT_ATTEMPT",
      label: `Broadcast attempt ${attempt.attempt} started`,
      at: attempt.started_at,
      source: "broadcaster submission log",
    });
    const outcome = attempt.outcome as Record<string, { at?: number }> | string | null;
    if (outcome && typeof outcome === "object") {
      const [kind, detail] = Object.entries(outcome)[0] ?? [];
      if (kind && detail && typeof detail.at === "number")
        stages.push({
          state: `ATTEMPT_${kind.toUpperCase()}`,
          label: `Attempt ${attempt.attempt} ${kind.replaceAll("_", " ")}`,
          at: detail.at,
          source: "broadcaster submission log",
        });
    } else if (typeof outcome === "string")
      stages.push({
        state: `ATTEMPT_${outcome.toUpperCase()}`,
        label: `Attempt ${attempt.attempt} ${outcome.replaceAll("_", " ")}`,
        at: attempt.started_at,
        source: "broadcaster submission log",
      });
  }
  const family = intent.built.candidate.operation_family_id;
  for (const e of events)
    if (e.kind === "operation_state_changed" && e.fields.operation_family_id === family)
      stages.push({
        state: String(e.fields.to),
        label: label(String(e.fields.to)),
        at: e.at,
        source: `reconciler signed event #${e.sequence} (${e.signing_key_id})`,
      });
  return stages
    .map((stage, index) => ({ stage, index }))
    .sort((a, b) => a.stage.at - b.stage.at || a.index - b.index)
    .map(({ stage }) => stage);
}

/** A case the console shows on Operations and at `/cases/{ref}`. */
export type CaseView = {
  /** Stable reference: `case:<case_id>` for reconciler cases, `operation:<family>` for operation uncertainty, `index:<profile>` for stale monitoring. */
  ref: string;
  kind: string;
  title: string;
  severity: "info" | "warning" | "critical";
  open: boolean;
  opened_at: number;
  /** Fact 1: affected funds and scope. */
  scope: string;
  /** Fact 2: whether a signature may exist. */
  signature_may_exist: boolean;
  /** Fact 3: evidence and its age. */
  evidence: { label: string; at: number | null }[];
  /** Fact 4: safe actions; never Mark balanced, Retry or Cancel after issuance. */
  safe_actions: string[];
  /** Owner recorded by the custody service, when the source has one. */
  backend_owner: string | null;
  intent_id: string | null;
  operation_family_id: string | null;
  detail: string;
};

/** The broadcaster's submission record, as `GET operations/{family}` returns it under `submission`. */
export type SubmissionView = {
  chain_profile_id: string;
  signed: { chain_tx_id: string; signed_bytes: string };
  attempts: { attempt: number; started_at: number; outcome: Record<string, unknown> | string }[];
  quarantined: boolean;
  cancel_requested_at?: number;
  last_observation: Record<string, unknown> | null;
  updated_at: number;
};

/** The submission record of `op`, or null when nothing was handed to a chain or the shape is unexpected. */
export function submissionOf(op: CustodyOperation): SubmissionView | null {
  const s = op.submission as SubmissionView | null;
  if (
    !s ||
    typeof s !== "object" ||
    typeof s.signed?.chain_tx_id !== "string" ||
    typeof s.signed?.signed_bytes !== "string" ||
    !Array.isArray(s.attempts) ||
    typeof s.quarantined !== "boolean"
  )
    return null;
  return s;
}

/** Sources and detail of a recorded `Conflict` observation, or null. */
export function conflictOf(sub: SubmissionView | null): { sources: string[]; detail: string } | null {
  const c = sub?.last_observation?.conflict as { sources?: unknown; detail?: unknown } | undefined;
  return c && Array.isArray(c.sources) ? { sources: c.sources.map(String), detail: String(c.detail ?? "") } : null;
}

/**
 * Whether the identical signed transaction may be handed to the chain again
 * (RFC 004 F6): a submission record exists, nothing quarantined it, no
 * cancellation was requested, and the outcome is uncertain or the
 * transaction was dropped by a reorg. The custody service rechecks all of it.
 */
export function rebroadcastAllowed(op: CustodyOperation): boolean {
  const sub = submissionOf(op);
  return (
    !!sub &&
    !sub.quarantined &&
    sub.cancel_requested_at === undefined &&
    ["ISSUANCE_UNKNOWN", "SUBMISSION_UNKNOWN", "REORGED"].includes(op.lifecycle)
  );
}

/**
 * Whether a signature for `record` may already exist: it was issued, its
 * dispatch to the signers is still in flight, or the issuance outcome was
 * lost. The custody service persists `dispatching` before it calls the
 * signers and keeps it on error, so no issuance record is not proof.
 */
export function signatureMayExist(record: CustodyIntentRecord): boolean {
  return !!record.issuance || record.dispatch === "dispatching" || record.last_error?.code === "ISSUANCE_UNCERTAIN";
}

const uncertain = new Set([
  "ISSUANCE_UNKNOWN",
  "SUBMISSION_UNKNOWN",
  "REORGED",
  "REPLACEMENT_PENDING",
]);

/**
 * Collect every open or resolved case: reconciler cases from the export,
 * operations in an uncertain lifecycle state (or still dispatching), and
 * chain profiles whose index cursor is stale under `policy`. Cases are
 * derived from backend facts on every read; the console never closes one.
 */
export function collectCases(
  exported: OperationsExport,
  records: CustodyIntentRecord[],
  operations: Record<string, CustodyOperation>,
  policy: FreshnessPolicy,
  now: number,
): CaseView[] {
  // The API names an insufficient-gas case after its intent and candidate
  // revision (`insufficient-gas-<intent>-r<revision>`). A replacement is
  // built only over a signed candidate, so revision n refused for funds
  // leaves n - 1 earlier signed candidates live; only it was not signed.
  const bumpOf = (c: OperationsExport["cases"][number]) => {
    const m = c.kind === "insufficient_gas" ? /^insufficient-gas-(.+)-r(\d+)$/.exec(c.case_id) : null;
    if (!m || !records.some((r) => r.intent.intent_id === m[1])) return 0;
    return Number(m[2]) - 1;
  };
  const cases: CaseView[] = exported.cases.map((c) => ({
    ref: `case:${c.case_id}`,
    kind: c.kind,
    title: c.kind.replaceAll("_", " "),
    severity: (["info", "warning", "critical"].includes(c.severity) ? c.severity : "warning") as CaseView["severity"],
    open: c.state.tag === "open",
    opened_at: c.opened_at,
    scope: [
      c.chain_profile_id,
      c.chain_wallet_id && `wallet ${c.chain_wallet_id}`,
      c.asset_id && `asset ${c.asset_id}`,
      c.amount_base_units && `${c.amount_base_units} base units`,
    ]
      .filter(Boolean)
      .join(" · "),
    signature_may_exist: bumpOf(c) > 0,
    evidence: [
      { label: `Reconciler case ${c.case_id}`, at: c.opened_at },
      ...(c.movement_id
        ? [{ label: `Movement ${c.movement_id}`, at: exported.movements.find((m) => m.movement_id === c.movement_id)?.observed_at ?? null }]
        : []),
      ...(c.checkpoint_id ? [{ label: `Checkpoint ${c.checkpoint_id}`, at: null }] : []),
      ...(c.workflow_id ? [{ label: `Workflow ${c.workflow_id}`, at: null }] : []),
    ],
    safe_actions:
      c.kind === "reconciliation_difference"
        ? ["Inspect the checkpoint and journal.", "Follow the authorized correction procedure; there is no Mark balanced."]
        : c.kind === "workflow_exhausted"
          ? ["Inspect the workflow and its child intents.", "Fix the underlying cause or propose a configuration change; resuming cannot raise the ceiling."]
          : c.kind === "insufficient_gas"
            ? [
                c.amount_base_units && c.asset_id
                  ? `Fund ${c.chain_wallet_id ? `wallet ${c.chain_wallet_id}` : "the wallet"} with at least ${c.amount_base_units} base units of ${c.asset_id} (the shortfall) through an ordinary approved transfer (or the fee-funding workflow).`
                  : "Fund the wallet's native asset by at least the shortfall in the detail above through an ordinary approved transfer (or the fee-funding workflow).",
                bumpOf(c) > 0
                  ? `Submit the fee replacement again once the funding finalizes; the case resolves itself. Only the replacement was not signed: ${bumpOf(c)} earlier signed ${bumpOf(c) === 1 ? "candidate is" : "candidates are"} still live and may execute, so do not treat this as an unsigned payment or create a new one.`
                  : "Submit the same transfer again once the funding finalizes; the case resolves itself. Nothing was signed, so there is nothing to cancel on chain.",
              ]
            : ["Inspect the movement evidence.", "Keep the funds out of available balance until resolved under administrative authority."],
    backend_owner: c.owner || null,
    intent_id: null,
    operation_family_id: null,
    detail:
      c.state.tag === "resolved"
        ? `${c.detail} Resolved: ${String(c.state.value.resolution)}.`
        : c.detail,
  }));
  for (const record of records) {
    const op = operations[record.intent.intent_id];
    if (!op) continue;
    const family = record.built.candidate.operation_family_id;
    const dispatching = record.dispatch === "dispatching";
    const issuanceUncertain = record.last_error?.code === "ISSUANCE_UNCERTAIN";
    const sub = submissionOf(op);
    const conflict = sub?.quarantined ? conflictOf(sub) : null;
    if (!uncertain.has(op.lifecycle) && !dispatching && !issuanceUncertain && !sub?.quarantined) continue;
    const submission = (op as unknown as { submission: null | { updated_at?: number } }).submission;
    const scope = `${record.intent.vault_id} · ${record.intent.chain_wallet_id} · ${record.intent.operation.asset_transfer.amount_base_units} base units of ${record.intent.operation.asset_transfer.asset_id} plus fee up to ${record.intent.constraints.max_network_fee_base_units}`;
    if (sub?.quarantined) {
      cases.push({
        ref: `operation:${family}`,
        kind: "rpc_disagreement",
        title: "Evidence sources disagree",
        severity: "critical",
        open: true,
        opened_at: sub.updated_at,
        scope,
        signature_may_exist: true,
        evidence: [
          { label: `Conflicting sources: ${conflict?.sources.join(", ") || "not recorded"}`, at: sub.updated_at },
          { label: `Operation lifecycle ${op.lifecycle} (frozen at the last agreed observation)`, at: null },
          { label: `Transaction ${sub.signed.chain_tx_id}`, at: null },
        ],
        safe_actions: [
          "Keep principal and maximum fee reserved: the custody service quarantined this operation and accepts no further chain evidence for it.",
          "Compare what each evidence source reports below, and restore or replace the source that is wrong.",
          "Do not rebroadcast, cancel, re-sign or mark it failed; resolving a quarantine needs authoritative chain evidence through the recovery procedure.",
        ],
        backend_owner: null,
        intent_id: record.intent.intent_id,
        operation_family_id: family,
        detail: conflict?.detail || "The configured evidence sources reported different observations for this transaction.",
      });
      continue;
    }
    cases.push({
      ref: `operation:${family}`,
      kind: op.lifecycle === "REORGED" ? "reorged" : "uncertain_outcome",
      title:
        op.lifecycle === "REORGED"
          ? "Chain reorganization"
          : op.lifecycle === "REPLACEMENT_PENDING"
            ? "Replacement pending"
            : "Outcome uncertain",
      severity: "critical",
      open: true,
      opened_at: submission?.updated_at ?? record.intent.created_at,
      scope,
      signature_may_exist: true,
      evidence: [
        { label: `Operation lifecycle ${op.lifecycle}`, at: submission?.updated_at ?? null },
        { label: `Dispatch state ${record.dispatch}`, at: null },
        ...(record.last_error ? [{ label: `Last error ${record.last_error.code}`, at: null }] : []),
      ],
      safe_actions: [
        "Keep principal and maximum fee reserved.",
        "Check evidence (refresh chain observation).",
        "Inspect the submission attempts and compare what each evidence source reports.",
        ...(rebroadcastAllowed(op) ? ["Rebroadcast the identical signed transaction: the same bytes, never a new signature."] : []),
        "Do not cancel, re-sign or create a replacement payment.",
      ],
      backend_owner: null,
      intent_id: record.intent.intent_id,
      operation_family_id: family,
      detail: lifecycleDisplay[op.lifecycle].action,
    });
  }
  for (const cursor of exported.cursors) {
    const fresh = freshnessOf(policy, "index", cursor.chain_profile_id, cursor.updated_at, now);
    if (!fresh.stale) continue;
    cases.push({
      ref: `index:${cursor.chain_profile_id}`,
      kind: "stale_index",
      title: "Stale index",
      severity: "warning",
      open: true,
      opened_at: cursor.updated_at,
      scope: `${cursor.chain_profile_id} · ${cursor.monitored_addresses} monitored addresses`,
      signature_may_exist: false,
      evidence: [
        { label: `Index cursor at height ${cursor.last_scanned_height ?? "none"}, finalized ${cursor.finalized_height}`, at: cursor.updated_at },
      ],
      safe_actions: [
        "Treat balances and deposits on this profile as stale; do not spend on them as live.",
        "Restore the indexer or RPC source, then refresh custody state.",
      ],
      backend_owner: null,
      intent_id: null,
      operation_family_id: null,
      detail: `Last scan ${fresh.age_seconds}s before this read; threshold ${fresh.threshold_seconds}s.`,
    });
  }
  return cases.sort((a, b) => Number(b.open) - Number(a.open) || b.opened_at - a.opened_at);
}
