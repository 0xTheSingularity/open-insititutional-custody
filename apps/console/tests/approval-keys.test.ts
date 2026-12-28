// Adding an approval key: an Approver's request, the console admin quorum and
// the custody admins' signatures, through the real console routes and custody
// bridge against a fake loopback custody API. The custody side (trust first,
// then the authority) runs in `services/api/tests/governance.rs`, and two
// passkeys approving a payment in `services/local-stack/tests/money_loop.rs`.
// Verify: `npm test -- --test-name-pattern "approval key"` from `apps/console`.
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { once } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { handle } from "../src/lib/server";
import { handleCustody } from "../src/lib/custody-server";
import { SoftPasskey } from "./passkey";
import { signIn } from "./session";

const TRUST = "cfg-0000000000000001";
const AUTHORITY = "cfg-0000000000000002";

async function world(t: TestContext) {
  const seen: string[] = [];
  // The custody service: two proposals in order, each needing two signatures.
  const fake = { people: null as any as [string, unknown][] | null, enrolled: null as any, signatures: { [TRUST]: 0, [AUTHORITY]: 0 } as Record<string, number>, due: true };
  const active = (id: string) => fake.signatures[id] >= 2 && (id === AUTHORITY || fake.due);
  const proposal = (id: string) => ({
    proposal_id: id,
    state: active(id) ? { active: { at_commit_sequence: 1 } } : fake.signatures[id] >= 2 ? { scheduled: { activates_at: 1_900_000_000 } } : "pending_approvals",
  });
  const server = createServer(async (request, response) => {
    let raw = "";
    for await (const chunk of request) raw += chunk;
    const body = raw ? JSON.parse(raw) : null;
    seen.push(`${request.method} ${request.url} ${request.headers.authorization?.slice(7)}${body?.credential_id ? ` ${body.credential_id}` : ""}`);
    response.setHeader("content-type", "application/json");
    const send = (value: unknown, status = 200) => {
      response.statusCode = status;
      response.end(JSON.stringify(value));
    };
    if (request.url === "/local/v1/admin-people") {
      if (request.method === "GET") return send({ server_signs: !fake.people, admin_quorum: 2, admin_keys: fake.people ?? [["local-admin-1", {}]] });
      fake.people = body.people;
      return send([{ proposal_id: "cfg-0000000000000009", signatures: [] }]);
    }
    if (request.url === "/local/v1/admin-changes") return send(fake.people ? [{ proposal_id: "cfg-0000000000000009", signatures: [{ credential_id: fake.people[0][0] }] }] : []);
    if (request.url === "/v1/approval-credentials") return send(active(AUTHORITY) ? [{ credential_id: fake.enrolled.credential.credential_id }] : []);
    if (request.url === "/v1/approval-credentials/enrollments") {
      fake.enrolled = body;
      return send([TRUST, AUTHORITY].filter((id) => !active(id)).map(proposal));
    }
    const sign = /^\/local\/v1\/configuration-proposals\/([^/]+)\/approve$/.exec(request.url!);
    if (sign) {
      fake.signatures[sign[1]] += 1;
      return send(proposal(sign[1]));
    }
    if (request.url!.endsWith("/activate")) return fake.due ? send(proposal(TRUST)) : send({ code: "POLICY_DENIED", detail: "not due" }, 403);
    return send({ code: "NOT_FOUND" }, 404);
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const directory = mkdtempSync(join(tmpdir(), "oic-approval-keys-"));
  t.after(() => {
    server.closeAllConnections();
    server.close();
    rmSync(directory, { recursive: true, force: true });
  });
  const env = {
    OIC_CONSOLE_CUSTODY_ORIGIN: `http://127.0.0.1:${(server.address() as { port: number }).port}`,
    OIC_CONSOLE_CUSTODY_TOKEN: "operator",
    OIC_CONSOLE_CUSTODY_READ_TOKEN: "read",
    OIC_CONSOLE_CUSTODY_ADMIN_TOKEN: "admin",
    OIC_CONSOLE_STATE_DIR: directory,
  };
  const saved = { ...process.env };
  Object.assign(process.env, env);
  t.after(() => {
    for (const key of Object.keys(process.env)) if (!(key in saved)) delete process.env[key];
    Object.assign(process.env, saved);
  });
  const call = async (base: string, path: string, cookie: string, method: string, body?: unknown) => {
    const request = new Request(`http://localhost:4174/${base}/v1/${path}`, {
      method,
      headers: { host: "localhost:4174", "x-oic-console": "1", "content-type": "application/json", cookie },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const response = base === "custody-api" ? await handleCustody(request, env) : await handle(request, directory);
    return { status: response.status, body: (await response.json()) as any };
  };
  const consoleCall = (path: string, cookie: string, method = "GET", body?: unknown) => call("console-api", path, cookie, method, body);
  const finish = (id: string, cookie: string) => call("custody-api", `approval-keys/${id}/enroll`, cookie, "POST");
  const approve = async (cookie: string, id: string) => {
    const key = new SoftPasskey();
    const options = await consoleCall("passkeys/options", cookie, "POST", {});
    await consoleCall("passkeys", cookie, "POST", { credential: key.create(options.body.challenge), password: "person-password-1" });
    const challenge = await consoleCall(`admin-changes/${id}/challenge`, cookie, "POST", {});
    return consoleCall(`admin-changes/${id}/approve`, cookie, "POST", { credential: key.get(challenge.body.challenge) });
  };
  const request = async (cookie: string, key: SoftPasskey, label = "YubiKey") => {
    const options = await consoleCall("approval-keys/options", cookie, "POST", {});
    return { options, made: await consoleCall("approval-keys", cookie, "POST", { credential: key.create(options.body.challenge), label }) };
  };
  const custodyCall = (path: string, cookie: string, method = "GET", body?: unknown) => call("custody-api", path, cookie, method, body);
  return { directory, env, seen, fake, consoleCall, custodyCall, finish, approve, request };
}

test("an approval key needs two admins, then the custody admins sign it in: trust first, then the authority", async (t) => {
  const { directory, seen, fake, consoleCall, finish, approve, request } = await world(t);
  const [first, second] = [signIn(directory, ["security_admin"]), signIn(directory, ["security_admin"])];
  const lena = signIn(directory, ["business_approver"]);
  const { options, made } = await request(lena, new SoftPasskey());
  assert.equal(made.status, 201, JSON.stringify(made.body));
  assert.equal(made.body.approvals.length, 0, "an approver who is not an admin does not count");
  const id = made.body.change_id;
  const me = (await consoleCall("session", lena)).body.principal.user_id;
  const { credential } = made.body.action.enrollment;
  assert.equal(credential.person_id, me, "the authority can refuse this person's own transfers");
  assert.notEqual(options.body.user.id, Buffer.from(me).toString("base64url"), "a fresh handle keeps the sign-in passkey");
  const web = credential.verifying_key.web_authn;
  assert.deepEqual([web.rp_id, web.allowed_origins, web.aaguid], ["localhost", ["http://localhost:8788"], null], "usable only on the approver page");
  assert.match(web.public_key_sec1, /^0[23][0-9a-f]{64}$/);

  assert.equal((await approve(first, id)).body.status, "pending");
  assert.equal((await finish(id, first)).status, 409, "one admin is not enough");
  assert.equal(seen.length, 0, "nothing reached the custody service before the quorum");
  assert.equal((await approve(second, id)).body.status, "applied");
  assert.equal((await finish(id, lena)).status, 403, "only an admin finishes it");

  const done = await finish(id, second);
  assert.deepEqual([done.status, done.body], [200, { state: "active" }]);
  assert.deepEqual(fake.enrolled, made.body.action.enrollment);
  assert.deepEqual(
    seen.filter((line) => line.includes("/approve ")),
    [TRUST, AUTHORITY].flatMap((p) => ["local-admin-1", "local-admin-2"].map((a) => `POST /local/v1/configuration-proposals/${p}/approve admin ${a}`)),
  );
  seen.length = 0;
  assert.deepEqual((await finish(id, first)).body, { state: "active" });
  assert.deepEqual(seen, ["GET /v1/approval-credentials admin"], "finishing again signs nothing");
});

test("an approval key waits out a scheduled trust change and finishes later", async (t) => {
  const { directory, fake, finish, approve, request } = await world(t);
  const [first, second] = [signIn(directory, ["security_admin", "business_approver"]), signIn(directory, ["security_admin"])];
  const { made } = await request(first, new SoftPasskey());
  assert.equal(made.body.approvals.length, 1, "an admin's own request is the first approval");
  await approve(second, made.body.change_id);
  fake.due = false;
  assert.deepEqual((await finish(made.body.change_id, second)).body, { state: "scheduled", activates_at: 1_900_000_000 });
  fake.due = true;
  assert.deepEqual((await finish(made.body.change_id, second)).body, { state: "active" });
});

test("an approval key is refused for the wrong role, a reused key and an approver page on another site", async (t) => {
  const { directory, consoleCall, request } = await world(t);
  signIn(directory, ["security_admin"]);
  signIn(directory, ["security_admin"]);
  const approver = signIn(directory, ["business_approver"]);
  assert.equal((await consoleCall("approval-keys/options", signIn(directory, ["treasury_operator"]), "POST", {})).status, 403);
  const key = new SoftPasskey();
  assert.equal((await request(approver, key)).made.status, 201);
  assert.equal((await request(approver, key)).made.status, 409, "the same key again");
  const again = await consoleCall("approval-keys/options", approver, "POST", {});
  assert.deepEqual(again.body.allow_credentials, [key.id.toString("base64url")], "the browser refuses the same device");
  process.env.OIC_CONSOLE_APPROVER_ORIGIN = "https://approve.example.com";
  assert.equal((await consoleCall("approval-keys/options", approver, "POST", {})).status, 409);
});

test("Admin keys take over signing: one key each, three admins, two votes, then the console signs nothing", async (t) => {
  const { directory, seen, fake, consoleCall, custodyCall, finish, approve, request } = await world(t);
  const admins = [signIn(directory, ["security_admin", "business_approver"])];
  // The fixture's first admin is the second person here.
  admins.push((globalThis as Record<string, unknown>)[`admin:${directory}`] as string);
  const add = async (cookie: string, key = new SoftPasskey()) => {
    const options = await consoleCall("admin-keys/options", cookie, "POST", {});
    return { key, made: await consoleCall("admin-keys", cookie, "POST", { credential: key.create(options.body.challenge), label: "YubiKey" }) };
  };
  assert.equal((await consoleCall("admin-keys/options", signIn(directory, ["treasury_operator"]), "POST", {})).status, 403);
  const first = await add(admins[0]);
  assert.equal(first.made.status, 201, JSON.stringify(first.made.body));
  assert.match(first.made.body.credential_id, /^admin-[0-9a-f]{32}$/);
  await add(admins[1]);
  assert.match((await consoleCall("admin-people", admins[0], "POST", {})).body.error, /needs 3 admins/, "two admins could not replace a lost key");
  admins.push(signIn(directory, ["security_admin"]));
  const missing = await consoleCall("admin-people", admins[0], "POST", {});
  assert.deepEqual([missing.status, /Still missing/.test(missing.body.error)], [409, true]);
  await add(admins[2]);
  // A second key replaces the first: a quorum counts keys, not people.
  const replaced = await add(admins[0]);

  // An approval key approved now is finished only after the hand-over.
  const approval = (await request(admins[0], new SoftPasskey())).made.body.change_id;
  assert.equal((await approve(admins[2], approval)).body.status, "applied");

  const voted = await consoleCall("admin-people", admins[2], "POST", {});
  assert.equal(voted.status, 201, JSON.stringify(voted.body));
  const vote = voted.body;
  assert.equal((await custodyCall(`admin-people/${vote.change_id}/apply`, admins[0], "POST")).status, 409, "one admin is not enough");
  assert.ok(!fake.people);
  assert.equal((await approve(admins[0], vote.change_id)).body.status, "applied");
  assert.equal((await custodyCall(`admin-people/${vote.change_id}/apply`, admins[1], "POST")).status, 200);
  const ids = fake.people!.map(([id]) => id);
  assert.equal(ids.length, 3);
  assert.ok(ids.includes(replaced.made.body.credential_id) && !ids.includes(first.made.body.credential_id));

  const mine = (await consoleCall("admin-keys", admins[0])).body;
  assert.equal(mine.sign_url, `http://localhost:8788/#change=next&keys=${replaced.key.id.toString("hex")}`);
  const now = (await custodyCall("admin-people", admins[0])).body;
  assert.deepEqual([now.server_signs, now.admins, now.waiting[0].signed_by], [false, ids, [ids[0]]]);

  seen.length = 0;
  assert.deepEqual((await finish(approval, admins[1])).body, { state: "signatures" });
  assert.ok(!seen.some((line) => line.includes("/approve")), "the console asks for no server signature");
});
