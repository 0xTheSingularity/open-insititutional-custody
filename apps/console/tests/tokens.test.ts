// Token rules through the real console routes and custody bridge, against a
// fake loopback custody API: who may look a token up and propose it, and
// that the console signs a custody proposal only after its admin quorum.
// The custody side (decimals read from chain, Token-2022 refused, material
// enrollment re-signed) runs in `services/api/tests/governance.rs`.
// Verify: `npm test -- --test-name-pattern "token"` from `apps/console`.
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { once } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { handle } from "../src/lib/server";
import { handleCustody } from "../src/lib/custody-server";
import { openStore } from "../src/lib/store";
import { SoftPasskey } from "./passkey";
import { signIn } from "./session";

type Seen = { method: string; url: string; auth: string; body: unknown };

async function world(t: TestContext) {
  const seen: Seen[] = [];
  // What the fake answers to activate; tests swap it to walk the outcomes.
  const fake = { destination: null as unknown, proposalState: "pending_approvals" as unknown, activate: { status: 403, body: { code: "POLICY_DENIED", detail: "widening change activates at 1900000000" } as unknown } };
  const server = createServer(async (request, response) => {
    let raw = "";
    for await (const chunk of request) raw += chunk;
    const body = raw ? JSON.parse(raw) : null;
    // Every proposal asks who signs; here the custody service itself does.
    if (request.url === "/local/v1/admin-people") return void response.setHeader("content-type", "application/json").end('{"server_signs":true}');
    seen.push({ method: request.method!, url: request.url!, auth: String(request.headers.authorization), body });
    response.setHeader("content-type", "application/json");
    if (request.url === "/v1/assets/lookup")
      return response.end(JSON.stringify({ facts: { network_id: "solana-devnet", asset: { spl_token: { mint: "0x" + "4d".repeat(32), token_program: "0x" + "06".repeat(32) } }, decimals: 9, symbol: "MEME", behavior: "standard", note: null }, enrolled_as: null }));
    if (request.url === "/v1/assets/proposals")
      return response.end(JSON.stringify({ proposal_id: "cfg-ab12cd34ef56", change: { asset: { asset: { symbol: "MEME", network_id: "solana-devnet" } } }, state: "pending_approvals", signatures: [] }));
    if (request.url === "/local/v1/configuration-proposals/cfg-ab12cd34ef56/approve")
      return response.end(JSON.stringify({ proposal_id: "cfg-ab12cd34ef56", state: { active: { at: 1, commit_sequence: null } }, signatures: [body] }));
    if (request.url === "/local/v1/catalog")
      return response.end(JSON.stringify({ profiles: [{ network_id: "singularity-testnet", adapter_id: "solana" }, { network_id: "bitcoin-signet", adapter_id: "bitcoin" }], destinations: [{ network_id: "singularity-testnet", address_display: "CLExNhNcTnbMnBqmrq7FmA8GStTr6hME2SV6CaxbyW4Y", display_name: "Old wallet" }] }));
    if (request.url === "/v1/destinations/proposals") {
      fake.destination = body;
      return response.end(JSON.stringify({ proposal_id: "cfg-de57de57de57", change: { destination: { destination: body } }, state: "pending_approvals", signatures: [] }));
    }
    if (request.url === "/local/v1/configuration-proposals/cfg-de57de57de57/approve")
      return response.end(JSON.stringify({ proposal_id: "cfg-de57de57de57", change: { destination: { destination: fake.destination } }, state: { active: { at: 1, commit_sequence: null } } }));
    if (request.url === "/v1/material-enrollment/proposals")
      return response.end(JSON.stringify({ proposal_id: "cfg-e27011e27011", change: { enrollment: {} }, state: "pending_approvals", signatures: [] }));
    if (request.url === "/local/v1/configuration-proposals/cfg-e27011e27011/approve")
      return response.end(JSON.stringify({ proposal_id: "cfg-e27011e27011", state: { active: { at: 1, commit_sequence: null } } }));
    if (request.url === "/v1/assets") return response.end("[]");
    if (request.url === "/v1/configuration-proposals/cfg-ab12cd34ef56" && request.method === "GET")
      return response.end(JSON.stringify({ proposal_id: "cfg-ab12cd34ef56", change: { asset: { asset: { symbol: "MEME", network_id: "solana-devnet" } } }, state: fake.proposalState, signatures: [] }));
    if (request.url === "/v1/configuration-proposals/cfg-ab12cd34ef56/activate") {
      response.statusCode = fake.activate.status;
      return response.end(JSON.stringify(fake.activate.body));
    }
    response.statusCode = 404;
    response.end(JSON.stringify({ code: "NOT_FOUND", detail: "fake" }));
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => new Promise<void>((resolve) => { server.closeAllConnections(); server.close(() => resolve()); }));
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  const directory = mkdtempSync(join(tmpdir(), "oic-tokens-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const env = {
    OIC_CONSOLE_CUSTODY_ORIGIN: `http://127.0.0.1:${address.port}`,
    OIC_CONSOLE_CUSTODY_TOKEN: "console-operator-bearer",
    OIC_CONSOLE_CUSTODY_ADMIN_TOKEN: "console-admin-bearer",
    OIC_CONSOLE_STATE_DIR: directory,
  };
  const custody = async (path: string, cookie: string, method = "GET", body?: unknown, overrides: Record<string, string | undefined> = {}) => {
    const response = await handleCustody(
      new Request(`http://localhost:4174/custody-api/v1/${path}`, {
        method,
        headers: { host: "localhost:4174", "x-oic-console": "1", "content-type": "application/json", cookie },
        body: body === undefined ? undefined : JSON.stringify(body),
      }),
      { ...env, ...overrides },
    );
    return { status: response.status, body: (await response.json()) as Record<string, unknown> };
  };
  const consoleCall = async (path: string, cookie: string, method = "GET", body?: unknown) => {
    const response = await handle(
      new Request(`http://localhost:4174/console-api/v1/${path}`, {
        method,
        headers: { host: "localhost:4174", "content-type": "application/json", "x-oic-console": "1", cookie },
        body: body === undefined ? undefined : JSON.stringify(body),
      }),
      directory,
    );
    return { status: response.status, body: (await response.json()) as Record<string, unknown> };
  };
  return { seen, fake, directory, custody, consoleCall };
}

async function passkey(consoleCall: Awaited<ReturnType<typeof world>>["consoleCall"], cookie: string) {
  const key = new SoftPasskey();
  const options = await consoleCall("passkeys/options", cookie, "POST", {});
  const added = await consoleCall("passkeys", cookie, "POST", { credential: key.create(options.body.challenge as string), password: "person-password-1" });
  assert.equal(added.status, 201, JSON.stringify(added.body));
  return key;
}

test("adding a token needs an admin quorum: proposers and viewers cannot look one up, and the console signs only after a second admin's passkey", async (t) => {
  const { seen, fake, directory, custody, consoleCall } = await world(t);
  const naman = signIn(directory, ["security_admin"]);
  const priya = signIn(directory, ["security_admin"]);
  const lena = signIn(directory, ["treasury_operator"]);
  const ravi = signIn(directory, ["viewer"]);
  const priyaKey = await passkey(consoleCall, priya);
  const lookup = { network_id: "solana-devnet", address: "MEMEmint111" };

  assert.equal((await custody("assets/lookup", lena, "POST", lookup)).status, 403, "a proposer cannot add tokens");
  assert.equal((await custody("assets/lookup", ravi, "POST", lookup)).status, 403, "a viewer cannot add tokens");
  assert.equal((await custody("assets", ravi)).status, 200, "a viewer still sees the token list");
  assert.equal((await custody("assets/lookup", naman, "POST", lookup, { OIC_CONSOLE_CUSTODY_ADMIN_TOKEN: undefined })).status, 503);
  const found = await custody("assets/lookup", naman, "POST", lookup);
  assert.equal(found.status, 200, JSON.stringify(found.body));
  assert.equal(seen.at(-1)!.auth, "Bearer console-admin-bearer", "admin routes use the admin bearer");

  // Only the allowed fields go upstream: decimals always come from chain.
  const proposed = await custody("assets/proposals", naman, "POST", { ...lookup, asset_id: "meme-devnet", decimals: 2 });
  assert.equal(proposed.status, 201, JSON.stringify(proposed.body));
  assert.deepEqual(seen.at(-1)!.body, { ...lookup, asset_id: "meme-devnet" });
  const change = proposed.body.change as { change_id: string; status: string; required: number };
  assert.deepEqual([change.status, change.required], ["pending", 2]);

  // The proposing admin alone cannot sign it, and nothing reaches the stack's admin keys.
  const early = await custody("configuration-proposals/cfg-ab12cd34ef56/sign", naman, "POST");
  assert.equal(early.status, 409);
  assert.ok(!seen.some((s) => s.url.endsWith("/approve")));

  const challenge = await consoleCall(`admin-changes/${change.change_id}/challenge`, priya, "POST", {});
  const approved = await consoleCall(`admin-changes/${change.change_id}/approve`, priya, "POST", { credential: priyaKey.get(challenge.body.challenge as string) });
  assert.equal(approved.body.status, "applied", JSON.stringify(approved.body));
  assert.equal((await custody("configuration-proposals/cfg-ab12cd34ef56/sign", lena, "POST")).status, 403, "only admins sign");
  const signed = await custody("configuration-proposals/cfg-ab12cd34ef56/sign", priya, "POST");
  assert.equal(signed.status, 200, JSON.stringify(signed.body));
  assert.deepEqual(seen.filter((s) => s.url.endsWith("/approve")).map((s) => (s.body as { credential_id: string }).credential_id), ["local-admin-1", "local-admin-2"]);
  const actions = ((await consoleCall("audit?action=custody", naman)).body.records as { action: string }[]).map((r) => r.action);
  for (const action of ["custody.lookup", "custody.asset", "custody.quorum", "custody.sign", "custody.signed"]) assert.ok(actions.includes(action), `${action} in ${actions}`);

  // A scheduled change activates only through an admin, and an early try says so.
  assert.equal((await custody("configuration-proposals/cfg-ab12cd34ef56/activate", lena, "POST")).status, 403);
  const early2 = await custody("configuration-proposals/cfg-ab12cd34ef56/activate", priya, "POST");
  assert.deepEqual([early2.status, String(early2.body.error).startsWith("Not due yet")], [409, true], JSON.stringify(early2.body));

  // A newer policy that went first leaves this one rejected with HTTP 200:
  // the console reports the reason and never logs it as in force.
  const proposal = { proposal_id: "cfg-ab12cd34ef56", signatures: [] };
  fake.activate = { status: 200, body: { ...proposal, state: { rejected: { reason: "policy epoch 7 superseded this change" } } } };
  const superseded = await custody("configuration-proposals/cfg-ab12cd34ef56/activate", priya, "POST");
  assert.equal(superseded.status, 409, JSON.stringify(superseded.body));
  assert.match(String(superseded.body.error), /rejected this change instead of activating it: policy epoch 7 superseded/);
  const logged = async () => ((await consoleCall("audit?action=custody", naman)).body.records as { action: string }[]).map((r) => r.action);
  assert.ok((await logged()).includes("custody.activation_rejected"));
  assert.ok(!(await logged()).includes("custody.activated"), "a rejected change is never logged as in force");
  fake.activate = { status: 200, body: { ...proposal, state: { active: { at: 2, commit_sequence: 9 } } } };
  assert.equal((await custody("configuration-proposals/cfg-ab12cd34ef56/activate", priya, "POST")).status, 200);
  assert.ok((await logged()).includes("custody.activated"));
});

test("a new payment address is checked, needs a second admin, and is then accepted by the signers", async (t) => {
  const { seen, directory, custody, consoleCall } = await world(t);
  const naman = signIn(directory, ["security_admin"]);
  const priya = signIn(directory, ["security_admin"]);
  const lena = signIn(directory, ["treasury_operator"]);
  const priyaKey = await passkey(consoleCall, priya);
  const ledger = { network_id: "singularity-testnet", address: "DmSEctu1Q6ejkKrae6tH5rPbPFTwDf8wvuDLk4CJ9my1", display_name: "Treasury Ledger", verification_evidence: "Read on the device" };
  const propose = (who: string, over = {}) => custody("destinations/proposals", who, "POST", { ...ledger, ...over });

  assert.equal((await propose(lena)).status, 403, "a proposer cannot add an address");
  assert.equal((await propose(naman, { address: ledger.address.slice(4) })).status, 422, "part of an address");
  assert.equal((await propose(naman, { verification_evidence: "" })).status, 422);
  assert.equal((await propose(naman, { network_id: "bitcoin-signet" })).status, 422);
  assert.equal((await propose(naman, { address: "CLExNhNcTnbMnBqmrq7FmA8GStTr6hME2SV6CaxbyW4Y" })).status, 409, "already allowed");
  assert.ok(!seen.some((s) => s.url === "/v1/destinations/proposals"), "no refused address reached custody");

  // Whatever else is sent, the record's fields are built here.
  const proposed = await propose(naman, { version: 9, administrative_signatures: ["x"], destination_id: "beneficiary-solana" });
  assert.equal(proposed.status, 201, JSON.stringify(proposed.body));
  const { destination_id, ...record } = seen.at(-1)!.body as Record<string, unknown>;
  assert.match(String(destination_id), /^treasury-ledger-[0-9a-f]{6}$/);
  assert.deepEqual(record, {
    version: 1, network_id: ledger.network_id, address: record.address, address_display: ledger.address, display_name: ledger.display_name,
    allowed_assets: [], verification_evidence: ledger.verification_evidence, activation_epoch: 1, administrative_signatures: [],
  });
  assert.match(String(record.address), /^0x[0-9a-f]{64}$/);
  const change = proposed.body.change as { change_id: string; summary: string; required: number };
  assert.deepEqual([change.required, change.summary], [2, `Allow payments to Treasury Ledger at ${ledger.address} on singularity-testnet`]);

  const sign = () => custody("configuration-proposals/cfg-de57de57de57/sign", priya, "POST");
  assert.equal((await sign()).status, 409, "not before the second admin approves");
  assert.ok(!seen.some((s) => s.url.endsWith("/approve") || s.url.startsWith("/v1/material-enrollment")));
  const challenge = await consoleCall(`admin-changes/${change.change_id}/challenge`, priya, "POST", {});
  await consoleCall(`admin-changes/${change.change_id}/approve`, priya, "POST", { credential: priyaKey.get(challenge.body.challenge as string) });
  assert.equal((await sign()).status, 200);
  assert.deepEqual(seen.slice(-5).map((s) => s.url.split("/").slice(-2).join("/")), [
    "cfg-de57de57de57/approve", "cfg-de57de57de57/approve", "material-enrollment/proposals", "cfg-e27011e27011/approve", "cfg-e27011e27011/approve",
  ]);
});

test("adding a token needs two admins: a lone admin can neither propose nor sign a custody change", async (t) => {
  const { seen, directory, custody } = await world(t);
  const naman = signIn(directory, ["security_admin"]);
  // The helper's bootstrap admin leaves, so naman is the only active admin.
  const db = openStore(directory);
  db.prepare("UPDATE users SET status = 'disabled' WHERE username = 'bootstrap-admin'").run();
  db.close();
  const lookup = { network_id: "solana-devnet", address: "MEMEmint111" };
  assert.equal((await custody("assets/lookup", naman, "POST", lookup)).status, 200, "looking up stays open");
  const proposed = await custody("assets/proposals", naman, "POST", { ...lookup, asset_id: "meme-devnet" });
  assert.equal(proposed.status, 409, JSON.stringify(proposed.body));
  const policy = await custody("policies/proposals", naman, "POST", { policy_id: "p", rules: [] });
  assert.equal(policy.status, 409, JSON.stringify(policy.body));
  assert.equal((await custody("configuration-proposals/cfg-ab12cd34ef56/sign", naman, "POST")).status, 409);
  assert.equal((await custody("configuration-proposals/cfg-ab12cd34ef56/activate", naman, "POST")).status, 409);
  assert.ok(!seen.some((s) => s.url.endsWith("/proposals") || s.url.endsWith("/approve") || s.url.endsWith("/activate")), "nothing reached custody");
});

test("a token whose console approval expired or was rejected can be opened for approval again, still needing a second admin", async (t) => {
  const { fake, directory, custody, consoleCall } = await world(t);
  const naman = signIn(directory, ["security_admin"]);
  const priya = signIn(directory, ["security_admin"]);
  const lena = signIn(directory, ["treasury_operator"]);
  const priyaKey = await passkey(consoleCall, priya);
  const proposed = await custody("assets/proposals", naman, "POST", { network_id: "solana-devnet", address: "MEMEmint111", asset_id: "meme-devnet" });
  const first = proposed.body.change as { change_id: string };
  assert.equal((await consoleCall(`admin-changes/${first.change_id}/reject`, priya, "POST", { reason: "not today" })).status, 200);

  // The custody proposal is still pending upstream; the console opens a new quorum for it.
  assert.equal((await custody("configuration-proposals/cfg-ab12cd34ef56/reopen", lena, "POST")).status, 403, "a proposer cannot reopen");
  const reopened = await custody("configuration-proposals/cfg-ab12cd34ef56/reopen", naman, "POST");
  assert.equal(reopened.status, 200, JSON.stringify(reopened.body));
  const again = reopened.body.change as { change_id: string; status: string; required: number; summary: string };
  assert.notEqual(again.change_id, first.change_id);
  assert.deepEqual([again.status, again.required, again.summary], ["pending", 2, "Enroll token MEME on solana-devnet"]);
  const repeat = await custody("configuration-proposals/cfg-ab12cd34ef56/reopen", naman, "POST");
  assert.equal((repeat.body.change as { change_id: string }).change_id, again.change_id, "an open change is reused");
  assert.equal((await custody("configuration-proposals/cfg-ab12cd34ef56/sign", naman, "POST")).status, 409, "still needs the second admin");

  const challenge = await consoleCall(`admin-changes/${again.change_id}/challenge`, priya, "POST", {});
  const approved = await consoleCall(`admin-changes/${again.change_id}/approve`, priya, "POST", { credential: priyaKey.get(challenge.body.challenge as string) });
  assert.equal(approved.body.status, "applied", JSON.stringify(approved.body));
  assert.equal((await custody("configuration-proposals/cfg-ab12cd34ef56/sign", priya, "POST")).status, 200);

  // A proposal no longer waiting for signatures is not reopened.
  fake.proposalState = { active: { at: 1, commit_sequence: null } };
  assert.equal((await custody("configuration-proposals/cfg-ab12cd34ef56/reopen", naman, "POST")).status, 409);
});
