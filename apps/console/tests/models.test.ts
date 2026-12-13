// Pure operator models: policy drafts, event replay, freshness, receive
// targets, workflows, cases, and migration gaps.
// Run with `npm test` from `apps/console`.
import assert from "node:assert/strict";
import { test } from "node:test";
import { diffPolicies, simulate, validateDraft, type PolicyContent } from "../src/lib/policy";
import { filterEvents, replayEvents, sequenceGaps } from "../src/lib/events";
import { freshnessOf, defaultFreshness, validateFreshness } from "../src/lib/freshness";
import {
  collectCases,
  readEvent,
  readExport,
  rebroadcastAllowed,
  receiveTargets,
  signatureMayExist,
  workflowView,
  type Workflow,
} from "../src/lib/operations-model";
import { gapReport, receiptProblems } from "../src/lib/migration";
import type { LocalCatalog } from "../src/lib/custody-model";

const rule = (id: string, over: Record<string, unknown> = {}) => ({
  rule_id: id,
  vaults: ["operating"],
  assets: ["native-evm"],
  destinations: [],
  purposes: ["settlement"],
  max_amount_per_operation: "1000",
  max_native_fee_per_operation: "50",
  rolling_limits: [{ window_seconds: 86400, max_outflow_base_units: "5000" }],
  required_approvals: 2,
  approval_roles: ["treasury_approver"],
  exclude_proposer: true,
  operating_window: null,
  ...over,
});
const active: PolicyContent = {
  rules: [rule("evm") as PolicyContent["rules"][number]],
  denied_destinations: ["bad-dest"],
  denied_assets: [],
  max_evidence_age_seconds: 120,
};
const ctx = { vaults: ["operating"], assets: ["native-evm"], destinations: ["bad-dest", "beneficiary-evm"] };

test("policy drafts: schema and semantic errors are reported, not silently accepted", () => {
  assert.deepEqual(validateDraft(active, ctx), []);
  const errors = validateDraft(
    {
      ...active,
      extra: 1,
      rules: [
        rule("evm", { vaults: ["cold"], required_approvals: 0, max_amount_per_operation: "1.5" }),
        rule("evm"),
      ],
    },
    ctx,
  );
  assert.ok(errors.some((e) => e.includes("Unknown field extra")));
  assert.ok(errors.some((e) => e.includes("unknown cold")));
  assert.ok(errors.some((e) => e.includes("zero required approvals")));
  assert.ok(errors.some((e) => e.includes("max_amount_per_operation")));
  assert.ok(errors.some((e) => e.includes("duplicated")));
  // Zero approvals is allowed only with the automated role, as in the kernel.
  assert.deepEqual(validateDraft({ ...active, rules: [rule("a", { required_approvals: 0, approval_roles: ["automated"] })] }, ctx), []);
});

test("token transfer over limit needs extra approvers: drafts keep approval tiers and the diff flags lowering them", () => {
  const tiered = (tiers: unknown) => ({ ...active, rules: [rule("evm", { approval_tiers: tiers })] }) as PolicyContent;
  // The base rule needs 2 approvals; the tier asks for 5 above 1,000,000 units.
  const five = [{ above_base_units: "1000000", required_approvals: 5 }];
  assert.deepEqual(validateDraft(tiered(five), ctx), []);
  assert.ok(validateDraft(tiered([{ above_base_units: "1e6", required_approvals: 2 }]), ctx).some((e) => e.includes("approval_tiers")));
  assert.ok(validateDraft(tiered([{ above_base_units: "5", required_approvals: 0 }]), ctx).some((e) => e.includes("approval_tiers")));
  const change = (before: PolicyContent, after: PolicyContent) =>
    diffPolicies(before, after).find((c) => c.field === "approval_tiers");
  assert.equal(change(tiered(five), tiered([]))?.expands, true, "dropping the tier lets large transfers pass with fewer approvers");
  assert.equal(change(tiered(five), tiered([{ above_base_units: "2000000", required_approvals: 5 }]))?.expands, true, "a higher threshold widens");
  assert.equal(change(tiered(five), tiered([{ above_base_units: "500000", required_approvals: 5 }]))?.expands, false, "a lower threshold narrows");
  assert.equal(change(tiered([]), tiered(five))?.expands, false);
});

test("policy drafts keep existing vault tiers, fee limits, authenticator allowlists and co-signers", () => {
  const controls = {
    vault_tiers: ["operating"],
    rolling_native_fee_limits: [{ window_seconds: 86400, max_outflow_base_units: "900" }],
    allowed_authenticator_aaguids: ["0x" + "ab".repeat(16)],
    cosigner: "risk-engine",
  };
  const guarded = (over: Record<string, unknown> = {}) =>
    ({ ...active, rules: [rule("evm", { ...controls, ...over })] }) as PolicyContent;
  assert.deepEqual(validateDraft(guarded(), ctx), [], "an active bundle with these controls stays editable");
  assert.ok(validateDraft(guarded({ vault_tiers: ["cold"] }), ctx).some((e) => e.includes("vault_tiers")));
  assert.ok(validateDraft(guarded({ allowed_authenticator_aaguids: ["0xab"] }), ctx).some((e) => e.includes("aaguids")));
  const change = (after: PolicyContent, field: string) =>
    diffPolicies(guarded(), after).find((c) => c.field === field);
  assert.equal(change(guarded({ vault_tiers: [] }), "vault_tiers")?.expands, true, "an empty tier list matches every tier");
  assert.equal(change(guarded({ rolling_native_fee_limits: [] }), "rolling_native_fee_limits")?.expands, true);
  assert.equal(change(guarded({ allowed_authenticator_aaguids: [] }), "allowed_authenticator_aaguids")?.expands, true);
  assert.equal(change(guarded({ cosigner: "other-bot" }), "cosigner")?.expands, true, "a different co-signer is not the one admins approved");
  const { cosigner: _dropped, ...rest } = controls;
  assert.equal(
    diffPolicies(guarded(), { ...active, rules: [rule("evm", rest)] } as PolicyContent).find((c) => c.field === "cosigner")?.expands,
    true,
    "removing the co-signer widens",
  );
  assert.equal(diffPolicies(guarded(), guarded()).length, 0);
});

test("policy diff marks privilege expansion and not narrowing", () => {
  const draft: PolicyContent = structuredClone(active);
  draft.rules[0].max_amount_per_operation = "999"; // narrower
  draft.rules[0].required_approvals = 1; // expands
  draft.rules[0].assets = []; // widens to every asset
  draft.denied_destinations = []; // removing a hard denial expands
  const byField = Object.fromEntries(diffPolicies(active, draft).map((c) => [c.field, c]));
  assert.equal(byField.max_amount_per_operation.expands, false);
  assert.equal(byField.required_approvals.expands, true);
  assert.equal(byField.assets.expands, true);
  assert.equal(byField.assets.after, "any (empty list)");
  assert.equal(byField.denied_destinations.expands, true);
  assert.equal(diffPolicies(active, active).length, 0);
});

test("simulation applies hard denial before rules and first match by scope", () => {
  const intent = (over: Record<string, string | number>) => ({
    intent_id: "i",
    external_reference: "r",
    vault_id: "operating",
    asset_id: "native-evm",
    destination_id: "beneficiary-evm",
    purpose: "settlement",
    amount_base_units: "1000",
    max_network_fee_base_units: "50",
    created_at: 0,
    ...over,
  });
  const draft = structuredClone(active);
  draft.rules[0].max_amount_per_operation = "999";
  draft.denied_destinations = [];
  const [edge, denied, purpose] = simulate(active, draft, [
    intent({}),
    intent({ destination_id: "bad-dest", amount_base_units: "1" }),
    intent({ purpose: "payroll" }),
  ]);
  // 1000 is exactly the active limit: allowed now, denied by the 999 draft.
  assert.equal(edge.active.decision, "requires_approvals");
  assert.deepEqual(edge.draft, { decision: "deny", reasons: ["AmountExceedsRule"], rule_id: "evm" });
  assert.equal(edge.loosens, false);
  assert.deepEqual(denied.active, { decision: "deny", reasons: ["DeniedDestination"], rule_id: null });
  assert.equal(denied.loosens, true);
  assert.deepEqual(purpose.active, { decision: "deny", reasons: ["NoMatchingRule", "PurposeNotPermitted"], rule_id: null });
});

test("token transfer over limit needs extra approvers: the simulation applies tiers and flags removing one", () => {
  const tiered = structuredClone(active);
  tiered.rules[0].approval_tiers = [{ above_base_units: "100", required_approvals: 3 }];
  const at = (amount: string) => ({
    intent_id: `i${amount}`,
    external_reference: amount,
    vault_id: "operating",
    asset_id: "native-evm",
    destination_id: "beneficiary-evm",
    purpose: "settlement",
    amount_base_units: amount,
    max_network_fee_base_units: "50",
    created_at: 0,
  });
  const [small, large] = simulate(tiered, active, [at("100"), at("101")]);
  assert.deepEqual([small.active, large.active].map((o) => o.decision === "requires_approvals" && o.required_approvals), [2, 3]);
  assert.equal(small.changed, false, "at the threshold the tier does not apply");
  assert.equal(large.changed, true);
  assert.equal(large.loosens, true, "dropping the tier lets 101 units pass with 2 approvers instead of 3");
});

const event = (sequence: number, kind = "checkpoint_published", fields: Record<string, unknown> = { checkpoint_id: `c${sequence}`, consistent: true }) =>
  readEvent({
    body: { sequence, event_id: `event-${sequence}`, at: 1000 + sequence, institution_id: "i", environment_id: "dev", kind: { [kind]: fields } },
    signing_key_id: "k",
    signature: {},
  });

test("sequence gaps: missing ranges, a missing first event and duplicates", () => {
  assert.deepEqual(sequenceGaps([1, 2, 3].map((s) => event(s))), { gaps: [], duplicates: [] });
  assert.deepEqual(sequenceGaps([2, 3, 7, 7, 8].map((s) => event(s))), {
    gaps: [{ from: 1, to: 1 }, { from: 4, to: 6 }],
    duplicates: [7],
  });
  const events = [event(1), event(2, "operation_state_changed", { intent_id: "trial-EVM-1", to: "SUBMITTED" })];
  assert.deepEqual(filterEvents(events, { text: "trial-evm" }).map((e) => e.sequence), [2]);
  assert.deepEqual(filterEvents(events, { kinds: ["checkpoint_published"], from: 1001, to: 1001 }).map((e) => e.sequence), [1]);
});

test("event replay pages until a short page and refuses a feed that does not advance", async () => {
  const all = Array.from({ length: 5 }, (_, i) => event(i + 1));
  const raw = (e: ReturnType<typeof event>) => ({
    body: { sequence: e.sequence, event_id: e.event_id, at: e.at, institution_id: "i", environment_id: "dev", kind: { [e.kind]: e.fields } },
    signing_key_id: "k",
  });
  const afters: number[] = [];
  const result = await replayEvents(async (after, limit) => {
    afters.push(after);
    return all.filter((e) => e.sequence > after).slice(0, limit).map(raw);
  }, 2);
  assert.deepEqual(afters, [0, 2, 4]);
  assert.equal(result.events.length, 5);
  assert.equal(result.complete, true);
  await assert.rejects(replayEvents(async () => [raw(all[0]), raw(all[0])], 2), /did not advance/);
});

test("freshness: per-profile override wins, boundary is inclusive, future evidence is age 0", () => {
  const policy = { defaults: { ...defaultFreshness.defaults, index: 60 }, profiles: { "solana-devsim-v1": { index: 30 } } };
  assert.equal(freshnessOf(policy, "index", "evm-devsim-v1", 940, 1000).stale, false);
  assert.equal(freshnessOf(policy, "index", "evm-devsim-v1", 939, 1000).stale, true);
  assert.equal(freshnessOf(policy, "index", "solana-devsim-v1", 960, 1000).stale, true);
  assert.equal(freshnessOf(policy, "index", null, 5000, 1000).age_seconds, 0);
  assert.deepEqual(validateFreshness(policy), []);
  assert.ok(validateFreshness({ ...policy, profiles: { p: { balances: 30 } } }).length);
  assert.ok(validateFreshness({ ...policy, defaults: { ...policy.defaults, events: 5 } }).length);
});

const activation = Object.fromEntries(
  ["public_key_agreement", "recovery_metadata", "monitoring_registration", "asset_network_configuration"].map((k) => [k, { actor: "dev", commitment: "c", committed_at: 1 }]),
);
const exportFixture = (over: { custody?: string; state?: string; activation?: unknown; cursorAt?: number; workflows?: unknown; movements?: unknown; cases?: unknown } = {}) => ({
  schema_version: 1,
  authority: { body: { commit_sequence: 3, authority_epoch: 1, state_hash: "h" } },
  operations: {
    revision: 1,
    enrollments: {
      "wallet-evm": {
        activation: over.activation === undefined ? { deposit_address_id: "wallet-evm", ...activation } : over.activation,
        address: {
          deposit_address_id: "wallet-evm",
          vault_id: "operating",
          chain_wallet_id: over.custody === "watch_only" ? null : "wallet-evm",
          chain_profile_id: "evm-devsim-v1",
          network_id: "evm-31337",
          address_display: "0xAbC",
          custody: over.custody ?? "controlled",
          state: over.state ?? "active",
          supported_assets: ["native-evm"],
          routing_reference: null,
          retired_at: null,
        },
        dust_threshold: "10",
      },
    },
    movements: over.movements ?? {},
    cases: over.cases ?? {},
    workflows: over.workflows ?? {},
    cursors: { "evm-devsim-v1": { chain_profile_id: "evm-devsim-v1", network_id: "evm-31337", last_scanned_height: 9, finalized_height: 8, monitored_addresses: 1, updated_at: over.cursorAt ?? 1000 } },
    backfills: [],
    events: [],
  },
});
const catalog = { assets: [{ asset_id: "native-evm", symbol: "DEV-ETH" }] } as unknown as LocalCatalog;

test("receive panel shows an address as ready only with controlled custody, activation and fresh monitoring", () => {
  const ready = receiveTargets(readExport(exportFixture()), catalog, defaultFreshness, 1100);
  assert.equal(ready[0].ready, true);
  for (const [over, expected] of [
    [{ custody: "watch_only" }, /Watch-only/],
    [{ state: "inactive" }, /not active/],
    [{ activation: null }, /Missing activation evidence/],
    [{ cursorAt: 900 }, /beyond the 120s threshold/],
  ] as const) {
    const [target] = receiveTargets(readExport(exportFixture(over)), catalog, defaultFreshness, 1100);
    assert.equal(target.ready, false);
    assert.ok(target.blockers.some((b) => expected.test(b)), JSON.stringify(target.blockers));
  }
});

test("workflow view: paused reason, remaining allowance never negative, unmet dependencies", () => {
  const w = (state: unknown, spent: string, cap: string): Workflow => ({
    workflow_id: "wf",
    kind: "sweep",
    trigger_id: "t",
    trigger: { tag: "deposit_accepted", value: { movement_id: "m1" } },
    vault_id: "operating",
    steps: [
      { step_index: 0, purpose: "fees", chain_wallet_id: "w", asset_id: "a", amount_base_units: "1", destination_id: "d", destination_version: 1, depends_on: [], intent_id: null, operation_family_id: null, state: "intent_created", attempts: 1, last_error: null },
      { step_index: 1, purpose: "internal", chain_wallet_id: "w", asset_id: "a", amount_base_units: "2", destination_id: "d", destination_version: 1, depends_on: [0], intent_id: null, operation_family_id: null, state: "blocked", attempts: 0, last_error: null },
    ],
    state: state as Workflow["state"],
    attempts: 1,
    max_attempts: 3,
    total_native_spent: spent,
    max_native_spend: cap,
    created_at: 0,
    updated_at: 0,
  });
  const paused = workflowView(w({ tag: "paused", value: { reason: "fee_ceiling", detail: "fee above cap" } }, "70", "100"));
  assert.equal(paused.label, "Paused: fee ceiling");
  assert.equal(paused.reason, "fee above cap");
  assert.equal(paused.remaining_native, "30");
  assert.deepEqual(paused.waiting, [{ step_index: 1, on: [0] }]);
  assert.equal(workflowView(w({ tag: "running", value: {} }, "150", "100")).remaining_native, "0");
});

test("cases: an insufficient-gas case names the exact shortfall to fund", () => {
  const gas = {
    case_id: "insufficient-gas-i1-r1", kind: "insufficient_gas", severity: "warning", chain_profile_id: "evm-devsim-v1",
    movement_id: null, checkpoint_id: null, workflow_id: null, chain_wallet_id: "wallet-evm", asset_id: "native-evm",
    amount_base_units: "1239767", detail: "available 0 < required 1239767", owner: "treasury-operations", state: { open: null }, opened_at: 900,
  };
  const [c] = collectCases(readExport(exportFixture({ cases: { [gas.case_id]: gas } })), [], {}, defaultFreshness, 1000);
  assert.equal(c.kind, "insufficient_gas");
  assert.ok(c.safe_actions[0].includes("at least 1239767 base units of native-evm"), c.safe_actions[0]);
  assert.ok(c.safe_actions[0].includes("wallet wallet-evm"));
  assert.equal(c.signature_may_exist, false);
  assert.ok(c.safe_actions[1].includes("Nothing was signed"));
  // A refused fee bump (revision 2): the original is signed and still live.
  const bump = { intent: { intent_id: "i1" }, built: { candidate: { operation_family_id: "fam-1" } }, dispatch: "ready", superseded: [{}] };
  const bumpGas = { ...gas, case_id: "insufficient-gas-i1-r2" };
  const [b] = collectCases(readExport(exportFixture({ cases: { [bumpGas.case_id]: bumpGas } })), [bump as never], {}, defaultFreshness, 1000);
  assert.equal(b.signature_may_exist, true);
  assert.ok(!b.safe_actions[1].includes("Nothing was signed"), b.safe_actions[1]);
  assert.ok(b.safe_actions[1].includes("1 earlier signed candidate is still live"), b.safe_actions[1]);
});

test("cases: an uncertain operation opens a case that says a signature may exist", () => {
  const record = {
    intent: { intent_id: "i1", vault_id: "operating", chain_wallet_id: "wallet-evm", created_at: 5, operation: { asset_transfer: { amount_base_units: "7", asset_id: "native-evm" } }, constraints: { max_network_fee_base_units: "3" } },
    built: { candidate: { operation_family_id: "fam-1" } },
    dispatch: "signed",
    last_error: null,
  };
  const cases = collectCases(
    readExport(exportFixture({ cursorAt: 0 })),
    [record as never],
    { i1: { lifecycle: "SUBMISSION_UNKNOWN", issuance: null, submission: null, operation_family_id: "fam-1" } },
    defaultFreshness,
    1000,
  );
  const op = cases.find((c) => c.ref === "operation:fam-1")!;
  assert.equal(op.signature_may_exist, true);
  assert.ok(op.safe_actions.some((a) => /Do not cancel, re-sign/.test(a)));
  assert.ok(!op.safe_actions.some((a) => /^(Retry|Cancel|Mark balanced)/.test(a)));
  assert.ok(cases.some((c) => c.ref === "index:evm-devsim-v1" && c.kind === "stale_index"));
  // No submission record: nothing was handed to a chain, so nothing to rebroadcast.
  assert.ok(!op.safe_actions.some((a) => /Rebroadcast/.test(a)));

  const submission = (over: Record<string, unknown>) => ({
    chain_profile_id: "evm-devsim-v1",
    signed: { chain_tx_id: "0xabc", signed_bytes: "0x01" },
    attempts: [{ attempt: 1, started_at: 900, outcome: "unknown" }],
    quarantined: false,
    last_observation: null,
    updated_at: 950,
    ...over,
  });
  const at = (lifecycle: string, sub: unknown) =>
    collectCases(readExport(exportFixture()), [record as never], { i1: { lifecycle, issuance: null, submission: sub, operation_family_id: "fam-1" } as never }, defaultFreshness, 1000)
      .find((c) => c.ref === "operation:fam-1");
  const op2 = { lifecycle: "SUBMISSION_UNKNOWN", issuance: null, submission: submission({}), operation_family_id: "fam-1" } as never;
  assert.equal(rebroadcastAllowed(op2), true);
  assert.ok(at("SUBMISSION_UNKNOWN", submission({}))!.safe_actions.some((a) => /Rebroadcast the identical signed transaction/.test(a)));
  assert.equal(rebroadcastAllowed({ ...(op2 as object), lifecycle: "REORGED" } as never), true);
  assert.equal(rebroadcastAllowed({ ...(op2 as object), lifecycle: "REPLACEMENT_PENDING" } as never), false, "a replacement is not the same bytes");
  assert.equal(rebroadcastAllowed({ ...(op2 as object), submission: submission({ cancel_requested_at: 960 }) } as never), false);

  // A quarantined family is an RPC-disagreement case naming both sources, with no rebroadcast.
  const quarantined = submission({ quarantined: true, last_observation: { conflict: { sources: ["rpc-a", "rpc-b"], detail: "rpc-a included, rpc-b not visible" } } });
  assert.equal(rebroadcastAllowed({ ...(op2 as object), submission: quarantined } as never), false);
  const disagreement = at("SUBMISSION_UNKNOWN", quarantined)!;
  assert.deepEqual([disagreement.kind, disagreement.signature_may_exist, disagreement.open], ["rpc_disagreement", true, true]);
  assert.match(disagreement.evidence[0].label, /rpc-a, rpc-b/);
  assert.equal(disagreement.detail, "rpc-a included, rpc-b not visible");
  assert.ok(disagreement.safe_actions.some((a) => /^Do not rebroadcast/.test(a)));
  // Quarantine opens a case even when the lifecycle itself looks settled.
  assert.equal(at("CONFIRMED", quarantined)?.kind, "rpc_disagreement");

  // A signature may exist without an issuance record while dispatch is in flight or was lost.
  const may = (over: Record<string, unknown>) => signatureMayExist({ ...record, issuance: null, ...over } as never);
  assert.deepEqual(
    [may({}), may({ dispatch: "dispatching" }), may({ dispatch: "ready", last_error: { code: "ISSUANCE_UNCERTAIN", detail: "" } }), may({ dispatch: "ready", last_error: { code: "POLICY_DENIED", detail: "" } })],
    [false, true, true, false],
  );
});

test("migration: canary gaps and receipt matching reject near misses", () => {
  const [target] = receiveTargets(readExport(exportFixture()), catalog, defaultFreshness, 1100);
  const manifest = { network_id: "evm-31337", asset_id: "native-evm", target_address: "0xabc", target_deposit_address_id: "wallet-evm" };
  const row = { row_id: "1", source_network: "evm-31337", source_address: "0x1", amount_base_units: "500", external_reference: "r1", instructed_at: 100 };
  assert.deepEqual(gapReport(manifest, row, target, [row]).filter((g) => g.severity === "blocking"), []);
  const blocking = gapReport(manifest, { ...row, source_network: "ethereum-mainnet", source_address: "0xABC" }, target, [row, { row_id: "2", external_reference: "r1" }]).filter((g) => g.severity === "blocking");
  assert.equal(blocking.length, 3);
  const movement = {
    movement_id: "m",
    chain_profile_id: "evm-devsim-v1",
    network_id: "evm-31337",
    deposit_address_id: "wallet-evm",
    chain_wallet_id: "wallet-evm",
    direction: "inbound",
    asset_id: "native-evm",
    amount_base_units: "500",
    counterparty: "0x1",
    tx_id: "t",
    acceptance: "accepted" as const,
    canonicality: "canonical",
    operation_family_id: null,
    observed_at: 150,
    updated_at: 150,
    observed_height: 1,
  };
  assert.deepEqual(receiptProblems(manifest, row, movement, false), []);
  assert.equal(receiptProblems(manifest, row, { ...movement, amount_base_units: "499" }, false).length, 1);
  assert.equal(receiptProblems(manifest, row, { ...movement, acceptance: "observed" }, false).length, 1);
  assert.equal(receiptProblems(manifest, row, { ...movement, observed_at: 99 }, false).length, 1);
  assert.equal(receiptProblems(manifest, row, movement, true).length, 1);
});
