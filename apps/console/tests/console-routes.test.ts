// Console-owned routes (`src/lib/console-routes.ts`): migration manifests,
// vault scope, policy drafts, freshness thresholds, and case owners.
// Run with `npm test` from `apps/console`.
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { once } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { handle } from "../src/lib/server";
import { signIn } from "./session";

// Console routes end to end through `handle`, against a fake custody API
// that serves a catalog and export the real read models accept.

const source = "0x52908400098527886E0F7030069857D2E4169EE7";
const target = "0x8617E340B3D01FA5F11F306F4090FD50E238070D";
const nowSeconds = () => Math.floor(Date.now() / 1000);

const policy = {
  policy_id: "policy",
  policy_epoch: 3,
  activation_epoch: 3,
  institution_id: "institution",
  environment_id: "dev",
  allowlist_version: 1,
  administrative_signatures: [{ credential_id: "admin-1" }],
  rules: [
    {
      rule_id: "evm",
      vaults: ["vault"],
      assets: ["eth"],
      destinations: [],
      purposes: ["settlement"],
      max_amount_per_operation: "1000",
      max_native_fee_per_operation: "50",
      rolling_limits: [],
      required_approvals: 1,
      approval_roles: ["treasury_approver"],
      exclude_proposer: true,
      operating_window: null,
    },
  ],
  denied_destinations: [],
  denied_assets: [],
  max_evidence_age_seconds: 120,
};

const catalog = {
  schema_version: 1,
  profile: "DEVELOPMENT-ONLY test fixture",
  institution_id: "institution",
  environment_id: "dev",
  proposer_credential_id: "proposer",
  event_verifying_key: "ab".repeat(32),
  vaults: [{ vault_id: "vault", display_name: "Local vault", policy_id: "policy" }],
  wallets: [
    {
      chain_wallet_id: "evm-wallet",
      vault_id: "vault",
      chain_profile_id: "evm",
      network_id: "ethereum-sepolia",
      address_display: target,
      key_id: "evm-key",
      active: true,
    },
  ],
  assets: [
    { asset_id: "eth", network_id: "ethereum-sepolia", asset: "native", behavior: "standard", decimals: 18, symbol: "ETH" },
  ],
  destinations: [
    { destination_id: "payee", version: 1, network_id: "ethereum-sepolia", address_display: "payee", display_name: "Payee", allowed_assets: ["eth"] },
  ],
  profiles: [
    { chain_profile_id: "evm", adapter_id: "evm", network_id: "ethereum-sepolia", display_name: "Sepolia", network_binding: "11155111" },
  ],
  policy,
  backend_limits: { recovery: "local only" },
};

const activation = Object.fromEntries(
  ["public_key_agreement", "recovery_metadata", "monitoring_registration", "asset_network_configuration"].map(
    (k) => [k, { actor: "dev", commitment: "c", committed_at: 1 }],
  ),
);

/** A movement into the target, observed now; `amount` and `id` vary per test. */
const movement = (id: string, amount: string) => ({
  movement: {
    movement_id: id,
    chain_profile_id: "evm",
    network_id: "ethereum-sepolia",
    deposit_address_id: "deposit-1",
    chain_wallet_id: "evm-wallet",
    direction: "inbound",
    asset_id: "eth",
    amount_base_units: amount,
    counterparty: source,
    tx_id: `tx-${id}`,
    acceptance: "accepted",
    canonicality: "canonical",
    operation_family_id: null,
    observed_at: nowSeconds() + 5,
    updated_at: nowSeconds() + 5,
    observed_state: { height: 10 },
  },
});

const exported = () => ({
  schema_version: 1,
  authority: { body: { commit_sequence: 3, authority_epoch: 1, state_hash: "h" } },
  operations: {
    revision: 1,
    enrollments: {
      "deposit-1": {
        activation: { deposit_address_id: "deposit-1", ...activation },
        address: {
          deposit_address_id: "deposit-1",
          vault_id: "vault",
          chain_wallet_id: "evm-wallet",
          chain_profile_id: "evm",
          network_id: "ethereum-sepolia",
          address_display: target,
          custody: "controlled",
          state: "active",
          supported_assets: ["eth"],
          routing_reference: null,
          retired_at: null,
        },
        dust_threshold: "1",
      },
    },
    movements: { a: movement("near-miss", "499"), b: movement("exact", "500") },
    cases: {},
    workflows: {},
    cursors: {
      evm: { chain_profile_id: "evm", network_id: "ethereum-sepolia", last_scanned_height: 9, finalized_height: 8, monitored_addresses: 1, updated_at: nowSeconds() },
    },
    backfills: [],
    events: [],
  },
});

async function setup(t: TestContext) {
  const server = createServer((request, response) => {
    const body = request.url === "/local/v1/catalog" ? catalog : request.url === "/v1/export" ? exported() : null;
    response.writeHead(body ? 200 : 404, { "content-type": "application/json" });
    response.end(JSON.stringify(body ?? { error: "not found" }));
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => new Promise<void>((resolve) => (server.closeAllConnections(), server.close(() => resolve()))));
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  const directory = mkdtempSync(join(tmpdir(), "oic-routes-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const env = {
    ...process.env,
    OIC_CONSOLE_CUSTODY_ORIGIN: `http://127.0.0.1:${address.port}`,
    OIC_CONSOLE_CUSTODY_TOKEN: "test-only-console-capability",
    OIC_CONSOLE_DEMO: undefined,
    VERCEL: undefined,
  };
  const saved = { ...process.env };
  Object.assign(process.env, env);
  delete process.env.OIC_CONSOLE_DEMO;
  delete process.env.VERCEL;
  t.after(() => {
    for (const key of Object.keys(process.env)) if (!(key in saved)) delete process.env[key];
    Object.assign(process.env, saved);
  });
  const call = async (cookie: string, path: string, method = "GET", body?: unknown) => {
    const response = await handle(
      new Request(`http://localhost:4174/console-api/v1/${path}`, {
        method,
        headers: { host: "localhost:4174", "content-type": "application/json", "x-oic-console": "1", cookie },
        body: body === undefined ? undefined : JSON.stringify(body),
      }),
      directory,
    );
    return { status: response.status, body: (await response.json()) as Record<string, any> };
  };
  return { directory, call };
}

test("migration: one canary, receipt must match exactly, and the owner cannot approve the batch", async (t) => {
  const { directory, call } = await setup(t);
  const owner = signIn(directory);
  const otherAdmin = signIn(directory, ["security_admin"]);
  const viewer = signIn(directory, ["viewer"]);
  assert.equal((await call(owner, "workspace", "PUT", { name: "Test", base_revision: 0 })).status, 200);
  const csv = `network,address,label\nethereum-sepolia,${source},Old custodian A\nethereum-sepolia,${source.replace("7E", "7e").replace(/.$/, "8")},Old custodian B`;
  const inventory = await call(owner, "inventory", "PUT", { csv, base_revision: 1 });
  assert.equal(inventory.status, 200, JSON.stringify(inventory.body));
  const rows = (inventory.body.setup.inventory as { network: string; address: string }[]).map((a, i) => ({
    source_network: a.network,
    source_address: a.address,
    amount_base_units: i === 0 ? "500" : "700",
    external_reference: `ref-${i}`,
    canary: false,
  }));
  const create = (r: typeof rows) =>
    call(owner, "migrations", "POST", { name: "Move A", purpose: "exit", target_deposit_address_id: "deposit-1", asset_id: "eth", rows: r });
  assert.equal((await create(rows)).status, 422, "no canary");
  assert.equal((await create(rows.map((r) => ({ ...r, canary: true })))).status, 422, "two canaries");
  assert.equal((await call(viewer, "migrations", "POST", {})).status, 403);
  const created = await create(rows.map((r, i) => ({ ...r, canary: i === 0 })));
  assert.equal(created.status, 201, JSON.stringify(created.body));
  const id = created.body.manifest_id as string;
  let revision = created.body.revision as number;
  const step = async (cookie: string, path: string, body: Record<string, unknown> = {}) => {
    const r = await call(cookie, `migrations/${id}/${path}`, "POST", { ...body, base_revision: revision });
    if (r.status === 200) revision = r.body.revision;
    return r;
  };
  // The second row waits for the batch approval.
  assert.equal((await step(owner, "rows/2/instruct")).status, 409);
  assert.equal((await step(otherAdmin, "approve")).status, 409, "canary not received yet");
  assert.equal((await step(owner, "rows/1/instruct")).status, 200);
  assert.equal((await call(owner, `migrations/${id}/rows/1/source-ack`, "POST", { reference: "x", base_revision: revision - 1 })).status, 409, "stale revision");
  assert.equal((await step(owner, "rows/1/source-ack", { reference: "SRC-77" })).status, 200);
  const nearMiss = await step(owner, "rows/1/receipt", { movement_id: "near-miss" });
  assert.equal(nearMiss.status, 409);
  assert.match(nearMiss.body.error, /Amount 499 differs from the row amount 500/);
  assert.equal((await step(owner, "rows/1/receipt", { movement_id: "exact" })).status, 200);
  const self = await step(owner, "approve");
  assert.equal(self.status, 403);
  assert.match(self.body.error, /owner cannot approve/);
  const approved = await step(otherAdmin, "approve");
  assert.equal(approved.status, 200);
  assert.equal(approved.body.status, "approved");
  assert.equal((await step(owner, "rows/2/instruct")).status, 200);
  const audit = await call(otherAdmin, "audit");
  assert.deepEqual(
    ((audit.body as { records: { action: string }[] }).records).map((a) => a.action).filter((a) => a.startsWith("migration.")).reverse(),
    ["migration.create", "migration.instruct", "migration.source_ack", "migration.receipt", "migration.approve", "migration.instruct"],
  );
});

test("migration: a person scoped to another vault cannot see or act on the manifest", async (t) => {
  const { directory, call } = await setup(t);
  const owner = signIn(directory);
  const elsewhere = signIn(directory, ["security_admin", "treasury_operator"], ["vault-a"]);
  const inScope = signIn(directory, ["viewer"], ["vault"]);
  assert.equal((await call(owner, "workspace", "PUT", { name: "Test", base_revision: 0 })).status, 200);
  const csv = `network,address,label\nethereum-sepolia,${source},Old custodian A`;
  assert.equal((await call(owner, "inventory", "PUT", { csv, base_revision: 1 })).status, 200);
  const created = await call(owner, "migrations", "POST", {
    name: "Move A",
    purpose: "exit",
    target_deposit_address_id: "deposit-1",
    asset_id: "eth",
    rows: [{ source_network: "ethereum-sepolia", source_address: source, amount_base_units: "500", external_reference: "r", canary: true }],
  });
  assert.equal(created.status, 201, JSON.stringify(created.body));
  const id = created.body.manifest_id as string;
  const base_revision = created.body.revision as number;
  for (const [method, path, body] of [
    ["PUT", "rows/1", { amount_base_units: "1", external_reference: "x" }],
    ["POST", "rows/1/instruct", {}],
    ["POST", "rows/1/source-ack", { reference: "x" }],
    ["POST", "rows/1/receipt", { movement_id: "exact" }],
    ["POST", "approve", {}],
  ] as const) {
    const r = await call(elsewhere, `migrations/${id}/${path}`, method, { ...body, base_revision });
    assert.equal(r.status, 403, `${method} ${path}`);
    assert.match(r.body.error, /outside your scope/);
  }
  assert.deepEqual((await call(elsewhere, "migrations")).body, []);
  const seen = (await call(inScope, "migrations")).body as unknown as { manifest_id: string; revision: number }[];
  assert.deepEqual(seen.map((m) => [m.manifest_id, m.revision]), [[id, base_revision]], "unchanged and visible in scope");
});

test("policy drafts start from the active epoch, reject invalid content and never activate", async (t) => {
  const { directory, call } = await setup(t);
  const admin = signIn(directory, ["security_admin"]);
  const auditor = signIn(directory, ["auditor"]);
  assert.equal((await call(auditor, "policy-drafts", "POST", { title: "x" })).status, 403);
  const draft = await call(admin, "policy-drafts", "POST", { title: "Raise limit" });
  assert.equal(draft.status, 201);
  assert.equal(draft.body.base_policy_epoch, 3);
  assert.equal(draft.body.status, "draft");
  const content = { ...draft.body.content, rules: [{ ...draft.body.content.rules[0], vaults: ["no-such-vault"] }] };
  const invalid = await call(admin, `policy-drafts/${draft.body.draft_id}`, "PUT", { content, base_revision: 1 });
  assert.equal(invalid.status, 422);
  assert.match(invalid.body.error, /no-such-vault/);
  const raised = { ...draft.body.content, rules: [{ ...draft.body.content.rules[0], max_amount_per_operation: "2000" }] };
  assert.equal((await call(admin, `policy-drafts/${draft.body.draft_id}`, "PUT", { content: raised, base_revision: 1 })).status, 200);
  assert.equal((await call(admin, `policy-drafts/${draft.body.draft_id}`, "PUT", { content: raised, base_revision: 1 })).status, 409);
  assert.equal((await call(admin, `policy-drafts/${draft.body.draft_id}/withdraw`, "POST", { base_revision: 2 })).status, 200);
  assert.equal((await call(admin, `policy-drafts/${draft.body.draft_id}`, "PUT", { content: raised, base_revision: 3 })).status, 409);
  const list = await call(auditor, "policy-drafts");
  assert.equal((list.body as unknown as { status: string }[])[0].status, "withdrawn");
});

test("freshness thresholds and case owners: readers read, only the right roles write", async (t) => {
  const { directory, call } = await setup(t);
  const admin = signIn(directory, ["security_admin"]);
  const viewer = signIn(directory, ["viewer"]);
  const read = await call(viewer, "freshness");
  assert.equal(read.status, 200);
  assert.equal(read.body.policy.defaults.index, 120);
  const policy = { defaults: { checkpoint: 120, index: 60, events: 300 }, profiles: { evm: { index: 30 } } };
  assert.equal((await call(viewer, "freshness", "PUT", { policy, base_revision: 0 })).status, 403);
  assert.equal((await call(admin, "freshness", "PUT", { policy: { ...policy, profiles: { evm: { index: 5 } } }, base_revision: 0 })).status, 422);
  assert.equal((await call(admin, "freshness", "PUT", { policy, base_revision: 0 })).status, 200);
  assert.equal((await call(admin, "freshness", "PUT", { policy, base_revision: 0 })).status, 409);
  assert.deepEqual((await call(viewer, "freshness")).body.policy, policy);

  const people = (await call(admin, "people")).body as unknown as { user_id: string; roles: string[] }[];
  const viewerId = people.find((p) => p.roles.join() === "viewer")!.user_id;
  const adminId = people.find((p) => p.roles.join() === "security_admin" && p.user_id !== people[0].user_id)!.user_id;
  const ref = encodeURIComponent("operation:family-1");
  assert.equal((await call(viewer, `cases/${ref}`, "PUT", { owner_user_id: adminId, base_revision: 0 })).status, 403);
  const noRole = await call(admin, `cases/${ref}`, "PUT", { owner_user_id: viewerId, base_revision: 0 });
  assert.equal(noRole.status, 422);
  assert.match(noRole.body.error, /role that can act on cases/);
  const assigned = await call(admin, `cases/${ref}`, "PUT", { owner_user_id: adminId, note: "check RPC", base_revision: 0 });
  assert.equal(assigned.status, 200);
  const cases = (await call(viewer, "cases")).body as unknown as { ref: string; owner_user_id: string }[];
  assert.deepEqual(cases.map((c) => [c.ref, c.owner_user_id]), [["operation:family-1", adminId]]);
});
