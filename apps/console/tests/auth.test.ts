// Console identity (`src/lib/auth.ts`): bootstrap, lockout, people
// management, and the custody bridge's capability and vault checks.
// Run with `npm test` from `apps/console`.
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { once } from "node:events";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { handle } from "../src/lib/server";
import { handleCustody } from "../src/lib/custody-server";
import { signIn } from "./session";

function state(t: TestContext) {
  const directory = mkdtempSync(join(tmpdir(), "oic-auth-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  return directory;
}

function consoleCall(directory: string) {
  return async (path: string, method = "GET", body?: unknown, cookie = "") => {
    const response = await handle(
      new Request(`http://localhost:4174/console-api/v1/${path}`, {
        method,
        headers: {
          host: "localhost:4174",
          "content-type": "application/json",
          "x-oic-console": "1",
          ...(cookie ? { cookie } : {}),
        },
        body: body === undefined ? undefined : JSON.stringify(body),
      }),
      directory,
    );
    return {
      status: response.status,
      body: (await response.json()) as Record<string, unknown> & unknown[],
      cookie: response.headers.get("set-cookie"),
    };
  };
}

test("bootstrap needs the one-time code from the state directory and works once", async (t) => {
  const directory = state(t);
  const call = consoleCall(directory);
  const session = await call("session");
  assert.equal(session.body.bootstrap_required, true);
  assert.equal(session.body.principal, null);
  assert.equal((await call("setup")).status, 401);
  const account = { username: "first-admin", display_name: "First", password: "correct horse battery" };
  assert.equal((await call("session/bootstrap", "POST", { ...account, bootstrap_code: "guess" })).status, 403);
  const code = readFileSync(join(directory, "bootstrap-code"), "utf8").trim();
  const created = await call("session/bootstrap", "POST", { ...account, bootstrap_code: code });
  assert.equal(created.status, 200);
  assert.match(created.cookie!, /^oic_session=[A-Za-z0-9_-]{43}; HttpOnly; SameSite=Strict/);
  assert.equal(existsSync(join(directory, "bootstrap-code")), false);
  const cookie = created.cookie!.split(";")[0];
  const me = await call("session", "GET", undefined, cookie);
  assert.deepEqual((me.body.principal as { roles: string[] }).roles, ["security_admin"]);
  assert.equal((await call("session/bootstrap", "POST", { ...account, username: "second", bootstrap_code: code })).status, 409);
  // Login is identity only: a fresh administrator cannot propose transfers.
  assert.ok(!(me.body.principal as { capabilities: string[] }).capabilities.includes("transfer.propose"));
});

test("five wrong passwords lock the account even against the right one", async (t) => {
  const directory = state(t);
  signIn(directory);
  const call = consoleCall(directory);
  for (let i = 0; i < 5; i++)
    assert.equal((await call("session/login", "POST", { username: "bootstrap-admin", password: "wrong-password-x" })).status, 401);
  assert.equal((await call("session/login", "POST", { username: "bootstrap-admin", password: "bootstrap-password-1" })).status, 429);
  // An unknown user gets the same answer as a wrong password.
  assert.equal(
    (await call("session/login", "POST", { username: "nobody-here", password: "whatever-password" })).body.error,
    "Username or password is incorrect.",
  );
});

test("people management: invite, role change, self-change and last-admin guards, offboarding", async (t) => {
  const directory = state(t);
  const admin = signIn(directory, ["security_admin"]);
  const viewer = signIn(directory, ["viewer"]);
  const call = consoleCall(directory);
  assert.equal((await call("people", "GET", undefined, viewer)).status, 403);
  assert.equal((await call("people", "POST", { username: "x-y", display_name: "X", roles: ["viewer"], vaults: ["*"] }, viewer)).status, 403);
  const invited = await call("people", "POST", { username: "approver-1", display_name: "Approver", roles: ["business_approver"], vaults: ["operating"] }, admin);
  assert.equal(invited.status, 201);
  const enrolled = await call("session/enroll", "POST", { username: "approver-1", invite_code: invited.body.invite_code, password: "approver-password" });
  assert.equal(enrolled.status, 200);
  assert.equal((await call("session/enroll", "POST", { username: "approver-1", invite_code: invited.body.invite_code, password: "approver-password" })).status, 403);
  const people = (await call("people", "GET", undefined, admin)).body as unknown as { user_id: string; username: string; roles: string[] }[];
  const me = people.find((p) => p.roles.includes("security_admin") && p.username.startsWith("person"))!;
  const bootstrap = people.find((p) => p.username === "bootstrap-admin")!;
  assert.equal((await call(`people/${me.user_id}`, "PUT", { roles: ["viewer"], vaults: ["*"] }, admin)).status, 403);
  // Removing Admin goes through an admin change. Two admins exist and the
  // bootstrap admin cannot vote on their own change, so `me` alone is the
  // quorum; then `me` is the last admin.
  assert.equal((await call(`people/${bootstrap.user_id}`, "PUT", { roles: ["auditor"], vaults: ["*"] }, admin)).status, 409);
  const demoted = await call("admin-changes", "POST", { kind: "role", user_id: bootstrap.user_id, roles: ["auditor"], vaults: ["*"] }, admin);
  assert.equal(demoted.body.status, "applied");
  const viewerId = people.find((p) => p.roles.includes("viewer"))!.user_id;
  const promoted = await call("admin-changes", "POST", { kind: "role", user_id: viewerId, roles: ["security_admin"], vaults: ["*"] }, admin);
  assert.equal(promoted.body.status, "applied");
  assert.equal((await call(`people/${viewerId}/disable`, "POST", {}, admin)).status, 200);
  // The disabled person's existing session stops working on the next request.
  assert.equal((await call("setup", "GET", undefined, viewer)).status, 401);
  const audit = (await call("audit", "GET", undefined, admin)).body.records as { action: string }[];
  assert.ok(audit.some((a) => a.action === "people.disable"));
  assert.ok(!JSON.stringify(audit).includes("approver-password"));
});

test("the bridge enforces capability and vault scope before reaching the custody API", async (t) => {
  const directory = state(t);
  const seen: string[] = [];
  const catalog = {
    wallets: [
      { chain_wallet_id: "w-ops", vault_id: "operating" },
      { chain_wallet_id: "w-cold", vault_id: "cold" },
    ],
    vaults: [{ vault_id: "operating" }, { vault_id: "cold" }],
  };
  const intents: Record<string, unknown> = {
    "i-ops": { intent: { vault_id: "operating" }, built: { candidate: { operation_family_id: "f-ops" } } },
    "i-cold": { intent: { vault_id: "cold" }, built: { candidate: { operation_family_id: "f-cold" } } },
  };
  const server = createServer((request, response) => {
    seen.push(`${request.method} ${request.url} ${request.headers.authorization}`);
    response.writeHead(200, { "content-type": "application/json" });
    const url = request.url!;
    if (url === "/local/v1/catalog") response.end(JSON.stringify(catalog));
    else if (url === "/local/v1/intents") response.end(JSON.stringify(Object.keys(intents)));
    else if (url.startsWith("/v1/intents/") && request.method === "GET") response.end(JSON.stringify(intents[decodeURIComponent(url.split("/")[3])]));
    else response.end("{}");
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => server.close());
  const port = (server.address() as { port: number }).port;
  const env = {
    OIC_CONSOLE_CUSTODY_ORIGIN: `http://127.0.0.1:${port}`,
    OIC_CONSOLE_CUSTODY_TOKEN: "operator-bearer",
    OIC_CONSOLE_CUSTODY_READ_TOKEN: "reader-bearer",
    OIC_CONSOLE_STATE_DIR: directory,
  };
  const call = (cookie: string, path: string, method = "GET", body?: string) =>
    handleCustody(
      new Request(`http://localhost:4174/custody-api/v1/${path}`, {
        method,
        headers: { host: "localhost:4174", "x-oic-console": "1", "content-type": "application/json", "idempotency-key": "k-1", cookie },
        body,
      }),
      env,
    );
  assert.equal((await call("", "catalog")).status, 401);
  const viewer = signIn(directory, ["viewer"]);
  assert.equal((await call(viewer, "intents/i-ops/submit", "POST")).status, 403);
  assert.equal((await call(viewer, "intents", "POST", '{"vault_id":"operating"}')).status, 403);
  assert.ok(!seen.some((s) => s.startsWith("POST")));
  // Reads use the read-only bearer; the operator bearer is used only for writes.
  assert.equal((await call(viewer, "catalog")).status, 200);
  assert.ok(seen.every((s) => s.endsWith("reader-bearer")));

  const scoped = signIn(directory, ["treasury_operator"], ["operating"]);
  const narrowed = (await (await call(scoped, "catalog")).json()) as typeof catalog;
  assert.deepEqual(narrowed.wallets.map((w) => w.chain_wallet_id), ["w-ops"]);
  assert.deepEqual(await (await call(scoped, "intents")).json(), ["i-ops"]);
  assert.equal((await call(scoped, "intents/i-cold")).status, 403);
  assert.equal((await call(scoped, "intents/i-ops")).status, 200);
  assert.equal((await call(scoped, "export")).status, 403);
  assert.equal((await call(scoped, "intents", "POST", '{"vault_id":"cold"}')).status, 403);
  seen.length = 0;
  assert.equal((await call(scoped, "intents/i-cold/submit", "POST")).status, 403);
  assert.ok(!seen.some((s) => s.startsWith("POST")));
  assert.equal((await call(scoped, "intents/i-ops/submit", "POST")).status, 200);
  assert.ok(seen.some((s) => s === "POST /v1/intents/i-ops/submit Bearer operator-bearer"));
});
