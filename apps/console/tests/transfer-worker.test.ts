// The transfer worker (`src/lib/transfer-worker.ts`) against a fake custody
// service: it sends an approved transfer once, never retries a refusal, and
// tells the right people. Run with
// `npm test -- --test-name-pattern "transfer worker"` from `apps/console`.
import assert from "node:assert/strict";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { audit } from "../src/lib/auth";
import { payableUntil, type CustodyIntentRecord } from "../src/lib/custody-model";
import { openStore } from "../src/lib/store";
import { tick } from "../src/lib/transfer-worker";

const catalog = JSON.parse(readFileSync(new URL("./fixtures/testnet-catalog.json", import.meta.url), "utf8"));
const seconds = () => Math.floor(Date.now() / 1000);

async function world(t: TestContext, over: { mode?: string; createdAt?: number; reply?: { status: number; code?: string } } = {}) {
  const asset = catalog.assets.find((a: { asset: unknown }) => a.asset === "native");
  const wallet = catalog.wallets.find((w: { network_id: string }) => w.network_id === asset.network_id);
  const destination = catalog.destinations.find((d: { network_id: string }) => d.network_id === asset.network_id);
  const grant = (id: string) => ({ body: { approver_credential_id: id, issued_at: seconds(), expires_at: seconds() + 86400 } });
  const state = { lifecycle: "AWAITING_APPROVAL", submits: 0, reply: over.reply ?? { status: 200 } };
  const record = {
    intent: {
      schema_version: 1, intent_id: "pay-1", institution_id: catalog.institution_id, environment_id: catalog.environment_id,
      vault_id: wallet.vault_id, chain_wallet_id: wallet.chain_wallet_id, chain_profile_id: wallet.chain_profile_id,
      operation: { asset_transfer: { asset_id: asset.asset_id, amount_base_units: "1", destination_id: destination.destination_id, destination_version: destination.version } },
      constraints: { max_network_fee_base_units: "1", approval_mode: over.mode ?? "bounded_direct_transfer", maximum_successful_payments: 1 },
      purpose: "settlement", external_reference: "INV-7 <!channel>", proposer_credential_id: catalog.proposer_credential_id,
      created_at: over.createdAt ?? seconds(),
    },
    built: {
      candidate: { operation_family_id: "fam-1", candidate_id: "c1", candidate_revision: 1, intent_id: "pay-1" },
      package: { wallet, asset, destination, policy: { ...catalog.policy, rules: [{ ...catalog.policy.rules[0], vaults: [], assets: [], destinations: [], purposes: [], required_approvals: 2 }] } },
    },
    approvals: [grant("a")],
    dispatch: "ready",
    issuance: null as unknown,
    last_error: null,
  };
  const server = createServer((req, res) => {
    const json = (status: number, body: unknown) => res.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(body));
    if (req.url === "/local/v1/intents") return json(200, ["pay-1"]);
    if (req.url === "/v1/operations/fam-1") return json(200, { operation_family_id: "fam-1", lifecycle: state.lifecycle, issuance: null, submission: null });
    if (req.method === "POST" && req.url === "/v1/intents/pay-1/submit") {
      assert.equal(req.headers.authorization, "Bearer operator");
      state.submits += 1;
      if (state.reply.status !== 200) return json(state.reply.status, { code: state.reply.code, detail: "https://user:secret@rpc.example" });
      Object.assign(record, { dispatch: "signed", issuance: { signed: { signed: { chain_tx_id: "tx" } } } });
      state.lifecycle = "SUBMITTED";
    }
    return json(200, record);
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const directory = mkdtempSync(join(tmpdir(), "oic-worker-"));
  t.after(() => {
    server.close();
    server.closeAllConnections();
    rmSync(directory, { recursive: true, force: true });
  });
  const db = openStore(directory);
  const person = db.prepare(
    "INSERT INTO users (user_id, username, display_name, roles, vaults, status, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, 'test', 0, 0)",
  );
  person.run("u1", "naman", "N", '["treasury_operator","business_approver"]', '["*"]', "active");
  person.run("u2", "priya", "U", '["business_approver"]', '["*"]', "active");
  person.run("u3", "lena", "A", '["business_approver"]', '["another-vault"]', "active");
  person.run("u4", "gone", "G", '["business_approver"]', '["*"]', "disabled");
  audit(db, "naman", "custody.intent_propose", "pay-1");
  db.close();
  const env = {
    OIC_CONSOLE_CUSTODY_ORIGIN: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    OIC_CONSOLE_CUSTODY_TOKEN: "operator",
    OIC_CONSOLE_PUBLIC_ORIGIN: "https://wallet.eto.test",
    OIC_CONSOLE_SSO_ISSUER: "https://eto.cloudflareaccess.com",
    OIC_CONSOLE_SSO_AUDIENCE: "aud",
    OIC_CONSOLE_SSO_DOMAIN: "eto.test",
    OIC_CONSOLE_SSO_ADMIN: "naman@eto.test",
    OIC_NOTIFY_SLACK_WEBHOOK: "https://hooks.slack.com/services/x",
    OIC_NOTIFY_EMAIL_ACCOUNT: "acct",
    OIC_NOTIFY_EMAIL_TOKEN: "email-token",
    OIC_NOTIFY_EMAIL_FROM: "wallet@eto.test",
  };
  const sent: { url: string; body: { text: string; to?: string[]; subject?: string } }[] = [];
  let down = false;
  const send = (async (url: string | URL | Request, init?: RequestInit) => {
    if (down) throw new Error("offline");
    sent.push({ url: String(url), body: JSON.parse(String(init?.body)) });
    return new Response("ok");
  }) as typeof fetch;
  return {
    record, state, sent, grant,
    pass: () => tick(directory, env, send),
    setDown: (value: boolean) => (down = value),
    audited: () => {
      const store = openStore(directory);
      try {
        return store.prepare("SELECT action, detail FROM console_audit WHERE actor = 'transfer-worker'").all().map((r) => ({ ...r }));
      } finally {
        store.close();
      }
    },
  };
}

test("transfer worker: asks the right approvers, then sends once and reports it", async (t) => {
  const w = await world(t);
  await w.pass();
  await w.pass();
  assert.equal(w.state.submits, 0, "one approval of two is not enough");
  assert.equal(w.sent.length, 2, "one Slack message and one email, not one per pass");
  const [slack, email] = w.sent;
  assert.match(slack.body.text, /^Approve /);
  assert.ok(!slack.body.text.includes("<!channel>"), "a reference cannot ping the channel");
  assert.match(slack.body.text, /https:\/\/wallet\.eto\.test\/transfers\/pay-1$/);
  assert.deepEqual(email.body.to, ["priya@eto.test"], "not the proposer, another vault's approver or a disabled person");

  w.record.approvals.push(w.grant("a"));
  await w.pass();
  assert.equal(w.state.submits, 0, "the same key twice is one approval");
  w.record.approvals.push(w.grant("b"));
  await w.pass();
  await w.pass();
  assert.equal(w.state.submits, 1);
  w.state.lifecycle = "FINALIZED_SUCCESS";
  await w.pass();
  await w.pass();
  assert.deepEqual(w.sent.filter((s) => s.body.subject).map((s) => s.body.subject!.split(" ")[0]), ["Approve", "Sending", "Sent"]);
  assert.deepEqual(w.sent.at(-1)!.body.to, ["naman@eto.test"], "the proposer hears the result");
  assert.deepEqual(w.audited(), [{ action: "transfer.auto_submit", detail: "" }]);
});

test("transfer worker: a refusal stops it, a passing error does not, and no error text leaks", async (t) => {
  const w = await world(t, { reply: { status: 503, code: "AUTHORITY_UNAVAILABLE" } });
  w.record.approvals.push(w.grant("b"));
  await w.pass();
  await w.pass();
  assert.equal(w.state.submits, 2, "a passing error is tried again");
  w.state.reply = { status: 409, code: "BUDGET_EXCEEDED" };
  await w.pass();
  await w.pass();
  assert.equal(w.state.submits, 3, "a refusal is not");
  assert.match(w.sent.at(-1)!.body.text, /spending limit/);
  assert.ok(!JSON.stringify([w.sent, w.audited()]).includes("secret"));
  assert.deepEqual(w.audited().map((r) => r.detail), ["AUTHORITY_UNAVAILABLE", "BUDGET_EXCEEDED"], "one record per change");
});

test("transfer worker: leaves exact, expired and uncertain transfers alone", async (t) => {
  const exact = await world(t, { mode: "exact_candidate" });
  exact.record.approvals.push(exact.grant("b"));
  await exact.pass();
  assert.equal(exact.state.submits, 0);

  const old = await world(t, { createdAt: seconds() - 86401 });
  old.record.approvals.push(old.grant("b"));
  await old.pass();
  assert.equal(old.state.submits, 0);
  assert.equal(old.sent.length, 0, "it ended before the worker first saw it");
  assert.equal(payableUntil(old.record as unknown as CustodyIntentRecord), old.record.intent.created_at + 86400);

  const unclear = await world(t);
  unclear.record.approvals.push(unclear.grant("b"));
  unclear.record.dispatch = "dispatching";
  unclear.state.lifecycle = "ISSUANCE_UNKNOWN";
  await unclear.pass();
  assert.equal(unclear.state.submits, 0);
  assert.match(unclear.sent[0].body.text, /Do not send another payment/);
});

test("transfer worker: an alert that fails is delivered later and never holds up a payment", async (t) => {
  const w = await world(t);
  t.mock.method(console, "error", () => undefined);
  w.record.approvals.push(w.grant("b"));
  w.setDown(true);
  await w.pass();
  assert.equal(w.state.submits, 1);
  assert.equal(w.sent.length, 0);
  w.setDown(false);
  await w.pass();
  await w.pass();
  assert.equal(w.sent.length, 2);
});
