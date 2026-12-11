// Team access rules, one test per rule, through the real console routes with
// software ES256 passkeys (`tests/passkey.ts`). Custody-side twins of these
// rules (approval quorum, self-approval, offboarded approval passkey, token
// tiers) run in `crates/authorization-state/tests/approvals.rs`.
// Verify: `npm test` from `apps/console`.
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { DatabaseSync } from "node:sqlite";
import { handle } from "../src/lib/server";
import { handleCustody } from "../src/lib/custody-server";
import { SoftPasskey } from "./passkey";
import { signIn } from "./session";

type Body = Record<string, unknown> & unknown[];

function state(t: TestContext) {
  const directory = mkdtempSync(join(tmpdir(), "oic-team-"));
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
    const text = await response.text();
    let parsed: Body;
    try {
      parsed = JSON.parse(text) as Body;
    } catch {
      parsed = { text } as unknown as Body;
    }
    return { status: response.status, body: parsed, cookie: response.headers.get("set-cookie")?.split(";")[0] ?? null, headers: response.headers };
  };
}

/** Register a new software passkey to the signed-in person behind `cookie`,
 * proving it with `existing` (a passkey they hold) or, for a first key, the
 * test password from `tests/session.ts`. */
async function addPasskey(call: ReturnType<typeof consoleCall>, cookie: string, existing?: SoftPasskey) {
  const key = new SoftPasskey();
  const options = await call("passkeys/options", "POST", {}, cookie);
  assert.equal(options.status, 200, JSON.stringify(options.body));
  const proof = options.body.proof as { kind: string; options?: { challenge: string } };
  const evidence =
    proof.kind === "passkey" ? { assertion: existing!.get(proof.options!.challenge) } : { password: "person-password-1" };
  const added = await call("passkeys", "POST", { credential: key.create(options.body.challenge as string), ...evidence }, cookie);
  assert.equal(added.status, 201, JSON.stringify(added.body));
  return key;
}

async function people(call: ReturnType<typeof consoleCall>, admin: string) {
  return (await call("people", "GET", undefined, admin)).body as unknown as {
    user_id: string;
    username: string;
    roles: string[];
    passkeys: number;
    status: string;
  }[];
}

test("passkey sign-in: an invitee enrolls with a passkey and signs in; wrong origin, reused challenge, no user verification and a cloned counter are refused", async (t) => {
  const directory = state(t);
  const admin = signIn(directory, ["security_admin"]);
  const call = consoleCall(directory);
  const invited = await call("people", "POST", { username: "lena", display_name: "Lena", roles: ["treasury_operator"], vaults: ["operating"] }, admin);
  const key = new SoftPasskey();
  const enrollOptions = await call("session/passkey/enroll-options", "POST", { username: "lena", invite_code: invited.body.invite_code });
  assert.equal(enrollOptions.status, 200);
  assert.equal((enrollOptions.body.rp as { id: string }).id, "localhost");
  const enrolled = await call("session/passkey/enroll", "POST", {
    username: "lena",
    invite_code: invited.body.invite_code,
    credential: key.create(enrollOptions.body.challenge as string),
  });
  assert.equal(enrolled.status, 200, JSON.stringify(enrolled.body));
  // The invitation is used up.
  assert.equal((await call("session/passkey/enroll-options", "POST", { username: "lena", invite_code: invited.body.invite_code })).status, 403);

  const login = async (credential: (challenge: string) => unknown) => {
    const options = await call("session/passkey/options", "POST", { username: "lena" });
    return call("session/passkey/login", "POST", { username: "lena", credential: credential(options.body.challenge as string) });
  };
  const ok = await login((c) => key.get(c));
  assert.equal(ok.status, 200);
  const me = await call("session", "GET", undefined, ok.cookie!);
  assert.deepEqual((me.body.principal as { roles: string[] }).roles, ["treasury_operator"]);

  const phishing = new SoftPasskey("http://localhost:9999");
  assert.equal((await login((c) => ({ ...phishing.get(c), id: key.id.toString("base64url") }))).status, 401, "another origin");
  const options = await call("session/passkey/options", "POST", { username: "lena" });
  const first = key.get(options.body.challenge as string);
  assert.equal((await call("session/passkey/login", "POST", { username: "lena", credential: first })).status, 200);
  assert.equal((await call("session/passkey/login", "POST", { username: "lena", credential: key.get(options.body.challenge as string) })).status, 401, "reused challenge");
  assert.equal((await login((c) => key.get(c, 0x01))).status, 401, "presence without user verification");
  key.counter = 0;
  assert.equal((await login((c) => key.get(c))).status, 401, "counter went backwards: cloned authenticator");
  // The success above reset the count; replay, UV and counter are three
  // failures, and two more lock the account even against a valid passkey.
  assert.equal((await login((c) => key.get(c, 0x01))).status, 401);
  assert.equal((await login((c) => key.get(c, 0x01))).status, 401);
  key.counter = 100;
  assert.equal((await login((c) => key.get(c))).status, 429);
});

test("passkey relying party follows an https public origin, such as an Amp portal", async (t) => {
  const saved = process.env.OIC_CONSOLE_PUBLIC_ORIGIN;
  t.after(() => {
    if (saved === undefined) delete process.env.OIC_CONSOLE_PUBLIC_ORIGIN;
    else process.env.OIC_CONSOLE_PUBLIC_ORIGIN = saved;
  });
  process.env.OIC_CONSOLE_PUBLIC_ORIGIN = "https://t-abc-p28956.onamp.dev/setup";
  const directory = state(t);
  const admin = signIn(directory, ["security_admin"]);
  const call = consoleCall(directory);
  const invited = await call("people", "POST", { username: "lena", display_name: "Lena", roles: ["treasury_operator"], vaults: ["operating"] }, admin);
  const options = await call("session/passkey/enroll-options", "POST", { username: "lena", invite_code: invited.body.invite_code });
  assert.equal((options.body.rp as { id: string }).id, "t-abc-p28956.onamp.dev");
  // A passkey made for localhost belongs to another site here.
  const local = new SoftPasskey();
  const refused = await call("session/passkey/enroll", "POST", { username: "lena", invite_code: invited.body.invite_code, credential: local.create(options.body.challenge as string) });
  assert.equal(refused.status, 401);
  const portal = new SoftPasskey("https://t-abc-p28956.onamp.dev", "t-abc-p28956.onamp.dev");
  const again = await call("session/passkey/enroll-options", "POST", { username: "lena", invite_code: invited.body.invite_code });
  const enrolled = await call("session/passkey/enroll", "POST", { username: "lena", invite_code: invited.body.invite_code, credential: portal.create(again.body.challenge as string) });
  assert.equal(enrolled.status, 200, JSON.stringify(enrolled.body));
  const login = await call("session/passkey/options", "POST", { username: "lena" });
  assert.equal((await call("session/passkey/login", "POST", { username: "lena", credential: portal.get(login.body.challenge as string) })).status, 200);
  // A plain-http public origin cannot hold passkeys; the console stays on localhost.
  process.env.OIC_CONSOLE_PUBLIC_ORIGIN = "http://192.168.1.5:4174";
  const local2 = await call("session/passkey/options", "POST", { username: "lena" });
  assert.equal(local2.body.rp_id, "localhost");
});

test("offboarded member's passkey refused", async (t) => {
  const directory = state(t);
  const admin = signIn(directory, ["security_admin"]);
  const approver = signIn(directory, ["business_approver"]);
  const call = consoleCall(directory);
  const key = await addPasskey(call, approver);
  const member = (await people(call, admin)).find((p) => p.roles.includes("business_approver"))!;
  assert.equal(member.passkeys, 1);
  const login = async () => {
    const options = await call("session/passkey/options", "POST", { username: member.username });
    return call("session/passkey/login", "POST", { username: member.username, credential: key.get(options.body.challenge as string) });
  };
  assert.equal((await login()).status, 200);
  const offboarded = await call(`people/${member.user_id}/disable`, "POST", {}, admin);
  assert.equal(offboarded.status, 200);
  assert.equal(offboarded.body.passkeys_revoked, 1);
  assert.equal((await login()).status, 401);
  assert.equal((await call("session", "GET", undefined, approver)).body.principal, null, "existing sessions end too");
  assert.equal((await people(call, admin)).find((p) => p.user_id === member.user_id)!.passkeys, 0);
});

test("admin change needs quorum: the proposer alone cannot grant Admin, the subject cannot vote, and a second admin's passkey step-up applies it", async (t) => {
  const directory = state(t);
  const naman = signIn(directory, ["security_admin"]);
  const priya = signIn(directory, ["security_admin"]);
  const hana = signIn(directory, ["business_approver"]);
  const call = consoleCall(directory);
  const priyaKey = await addPasskey(call, priya);
  const hanaId = (await people(call, naman)).find((p) => p.roles.includes("business_approver"))!.user_id;

  // Saving Admin directly is refused; it has to be proposed.
  assert.equal((await call(`people/${hanaId}`, "PUT", { roles: ["security_admin"], vaults: ["*"] }, naman)).status, 409);
  assert.equal((await call("people", "POST", { username: "new-admin", display_name: "New", roles: ["security_admin"], vaults: ["*"] }, naman)).status, 422);
  const proposed = await call("admin-changes", "POST", { kind: "role", user_id: hanaId, roles: ["security_admin"], vaults: ["*"] }, naman);
  assert.equal(proposed.status, 201);
  assert.equal(proposed.body.status, "pending");
  assert.equal(proposed.body.required, 2);
  const id = proposed.body.change_id as string;
  assert.ok(!(await people(call, naman)).find((p) => p.user_id === hanaId)!.roles.includes("security_admin"), "nothing applies before the quorum");

  // A non-admin cannot vote, and an approval without a fresh passkey assertion is refused.
  assert.equal((await call(`admin-changes/${id}/approve`, "POST", { credential: {} }, hana)).status, 403);
  assert.equal((await call(`admin-changes/${id}/approve`, "POST", { credential: {} }, priya)).status, 422);
  const challenge = await call(`admin-changes/${id}/challenge`, "POST", {}, priya);
  // A sign-in challenge cannot be used for this step-up.
  const loginChallenge = await call("session/passkey/options", "POST", { username: "person-2" });
  assert.equal((await call(`admin-changes/${id}/approve`, "POST", { credential: priyaKey.get(loginChallenge.body.challenge as string) }, priya)).status, 403);
  const approved = await call(`admin-changes/${id}/approve`, "POST", { credential: priyaKey.get(challenge.body.challenge as string) }, priya);
  assert.equal(approved.status, 200, JSON.stringify(approved.body));
  assert.equal(approved.body.status, "applied");
  assert.ok((await people(call, naman)).find((p) => p.user_id === hanaId)!.roles.includes("security_admin"));

  // Removing Admin from Hana: Hana cannot vote on her own change.
  const hanaKey = await addPasskey(call, hana);
  const removal = await call("admin-changes", "POST", { kind: "role", user_id: hanaId, roles: ["business_approver"], vaults: ["*"] }, naman);
  assert.equal(removal.body.status, "pending");
  const removalId = removal.body.change_id as string;
  const hanaChallenge = await call(`admin-changes/${removalId}/challenge`, "POST", {}, hana);
  const own = await call(`admin-changes/${removalId}/approve`, "POST", { credential: hanaKey.get(hanaChallenge.body.challenge as string) }, hana);
  assert.equal(own.status, 403);
  assert.match(own.body.error as string, /own roles/);
  const rejected = await call(`admin-changes/${removalId}/reject`, "POST", { reason: "Hana stays on call" }, priya);
  assert.equal(rejected.body.status, "rejected");
  assert.equal((await call(`admin-changes/${removalId}/approve`, "POST", { credential: {} }, priya)).status, 409);
});

test("self-approval refused: the proposer of an admin change cannot approve it, and a transfer intent must name its signed-in proposer", async (t) => {
  const directory = state(t);
  const naman = signIn(directory, ["security_admin", "treasury_operator"]);
  signIn(directory, ["security_admin"]);
  signIn(directory, ["viewer"]);
  const call = consoleCall(directory);
  const namanKey = await addPasskey(call, naman);
  const targetId = (await people(call, naman)).find((p) => p.roles.includes("viewer"))!.user_id;
  const proposed = await call("admin-changes", "POST", { kind: "role", user_id: targetId, roles: ["security_admin"], vaults: ["*"] }, naman);
  const id = proposed.body.change_id as string;
  const challenge = await call(`admin-changes/${id}/challenge`, "POST", {}, naman);
  const self = await call(`admin-changes/${id}/approve`, "POST", { credential: namanKey.get(challenge.body.challenge as string) }, naman);
  assert.equal(self.status, 403);
  assert.match(self.body.error as string, /You proposed this change/);
  assert.equal(((await call("admin-changes", "GET", undefined, naman)).body[0] as { status: string }).status, "pending");

  // The custody bridge forwards an intent only when it names the signed-in
  // member as proposer; the authority then refuses that member's approval.
  const env = {
    OIC_CONSOLE_CUSTODY_ORIGIN: "http://127.0.0.1:1",
    OIC_CONSOLE_CUSTODY_TOKEN: "operator-bearer",
    OIC_CONSOLE_STATE_DIR: directory,
  };
  const me = (await call("session", "GET", undefined, naman)).body.principal as { user_id: string };
  const create = (proposer: string) =>
    handleCustody(
      new Request("http://localhost:4174/custody-api/v1/intents", {
        method: "POST",
        headers: { host: "localhost:4174", "x-oic-console": "1", "content-type": "application/json", "idempotency-key": "k-1", cookie: naman },
        body: JSON.stringify({ vault_id: "operating", proposer_credential_id: proposer }),
      }),
      env,
    );
  const other = await create("local-proposer");
  assert.equal(other.status, 403);
  assert.match(((await other.json()) as { error: string }).error, /name you as its proposer/);
  // Naming yourself passes the console's checks and reaches the custody
  // service (unreachable here, so the outcome is reported unknown).
  const mine = await create(me.user_id);
  assert.notEqual(mine.status, 403);
});

test("viewer cannot propose: the console hides and the API refuses transfers, invitations and admin changes", async (t) => {
  const directory = state(t);
  signIn(directory, ["security_admin"]);
  const viewer = signIn(directory, ["viewer"]);
  const call = consoleCall(directory);
  const me = (await call("session", "GET", undefined, viewer)).body.principal as { capabilities: string[] };
  // The navigation and composer read these capabilities, so the viewer never sees a propose control.
  assert.ok(!me.capabilities.includes("transfer.propose"));
  assert.ok(!me.capabilities.includes("people.manage"));
  const create = await handleCustody(
    new Request("http://localhost:4174/custody-api/v1/intents", {
      method: "POST",
      headers: { host: "localhost:4174", "x-oic-console": "1", "content-type": "application/json", "idempotency-key": "k-1", cookie: viewer },
      body: JSON.stringify({ vault_id: "operating" }),
    }),
    { OIC_CONSOLE_CUSTODY_ORIGIN: "http://127.0.0.1:1", OIC_CONSOLE_CUSTODY_TOKEN: "t", OIC_CONSOLE_STATE_DIR: directory },
  );
  assert.equal(create.status, 403);
  assert.equal((await call("people", "POST", { username: "x-y", display_name: "X", roles: ["viewer"], vaults: ["*"] }, viewer)).status, 403);
  assert.equal((await call("admin-changes", "POST", { kind: "setting", key: "mainnet_enabled", value: true }, viewer)).status, 403);
  assert.equal((await call("audit", "GET", undefined, viewer)).status, 403);
});

test("audit log is append-only and hash-chained, and exports as JSON or CSV", async (t) => {
  const directory = state(t);
  const admin = signIn(directory, ["security_admin"]);
  signIn(directory, ["viewer"]);
  const call = consoleCall(directory);
  const log = await call("audit?action=people", "GET", undefined, admin);
  const records = log.body.records as { sequence: number; action: string; hash: string; prev_hash: string }[];
  assert.ok(records.length >= 2 && records.every((r) => r.action.startsWith("people.")));
  assert.deepEqual(log.body.chain, { ok: true, records: (log.body.chain as { records: number }).records, head: (log.body.chain as { head: string }).head, broken_at: null });

  const json = await call("audit/export?format=json", "GET", undefined, admin);
  assert.equal(json.status, 200);
  assert.match(json.headers.get("content-disposition")!, /attachment; filename="console-audit-.*\.json"/);
  const exported = json.body as unknown as { records: { sequence: number; hash: string; prev_hash: string }[]; chain: { ok: boolean } };
  assert.ok(exported.chain.ok);
  exported.records.slice(1).forEach((r, i) => assert.equal(r.prev_hash, exported.records[i].hash));
  const csv = await call("audit/export?format=csv", "GET", undefined, admin);
  assert.match(csv.headers.get("content-type")!, /^text\/csv/);
  assert.match((csv.body as unknown as { text: string }).text, /^"sequence","at_iso","actor","action","subject","detail","prev_hash","hash"\r\n/);

  // SQLite refuses edits and deletions; an edit made around the triggers breaks the chain.
  const db = new DatabaseSync(join(directory, "console.sqlite"));
  t.after(() => db.close());
  assert.throws(() => db.exec("UPDATE console_audit SET detail = 'edited' WHERE sequence = 1"), /append-only/);
  assert.throws(() => db.exec("DELETE FROM console_audit WHERE sequence = 1"), /append-only/);
  db.exec("DROP TRIGGER console_audit_append_only_update; UPDATE console_audit SET detail = 'edited' WHERE sequence = 2");
  const broken = (await call("audit", "GET", undefined, admin)).body.chain as { ok: boolean; broken_at: number };
  assert.deepEqual([broken.ok, broken.broken_at], [false, 2]);
});

test("mainnet stays off until an admin quorum turns it on, and turning it off applies at once", async (t) => {
  const directory = state(t);
  const naman = signIn(directory, ["security_admin"]);
  const priya = signIn(directory, ["security_admin"]);
  const call = consoleCall(directory);
  const priyaKey = await addPasskey(call, priya);
  assert.equal((await call("settings", "GET", undefined, naman)).body.mainnet_enabled, false);
  const on = await call("admin-changes", "POST", { kind: "setting", key: "mainnet_enabled", value: true }, naman);
  assert.equal(on.body.status, "pending");
  assert.equal((await call("settings", "GET", undefined, naman)).body.mainnet_enabled, false);
  const challenge = await call(`admin-changes/${on.body.change_id}/challenge`, "POST", {}, priya);
  const applied = await call(`admin-changes/${on.body.change_id}/approve`, "POST", { credential: priyaKey.get(challenge.body.challenge as string) }, priya);
  assert.equal(applied.body.status, "applied");
  assert.equal((await call("settings", "GET", undefined, naman)).body.mainnet_enabled, true);
  const off = await call("admin-changes", "POST", { kind: "setting", key: "mainnet_enabled", value: false }, naman);
  assert.equal(off.body.status, "applied");
  assert.equal((await call("settings", "GET", undefined, naman)).body.mainnet_enabled, false);
  const actions = ((await call("audit?action=admin_change", "GET", undefined, naman)).body.records as { action: string }[]).map((r) => r.action);
  assert.deepEqual(actions.reverse(), ["admin_change.propose", "admin_change.approve", "admin_change.apply", "admin_change.propose", "admin_change.apply"]);
});

test("adding a passkey needs proof: a stolen session alone cannot register a key", async (t) => {
  const directory = state(t);
  const member = signIn(directory, ["business_approver"]);
  const call = consoleCall(directory);
  const attacker = new SoftPasskey();
  const first = await call("passkeys/options", "POST", {}, member);
  assert.equal((first.body.proof as { kind: string }).kind, "password");
  const noPassword = await call("passkeys", "POST", { credential: attacker.create(first.body.challenge as string) }, member);
  assert.equal(noPassword.status, 403);
  const own = await addPasskey(call, member);

  // With a passkey on file, the password no longer suffices: only an
  // assertion from that passkey does.
  const second = await call("passkeys/options", "POST", {}, member);
  assert.equal((second.body.proof as { kind: string }).kind, "passkey");
  const byPassword = await call(
    "passkeys",
    "POST",
    { credential: attacker.create(second.body.challenge as string), password: "person-password-1" },
    member,
  );
  assert.equal(byPassword.status, 403);
  await addPasskey(call, member, own);
});

test("wrong passwords when adding a first passkey lock the account", async (t) => {
  const directory = state(t);
  const member = signIn(directory, ["business_approver"]);
  const call = consoleCall(directory);
  const attacker = new SoftPasskey();
  for (let i = 0; i < 5; i++) {
    const options = await call("passkeys/options", "POST", {}, member);
    const guess = await call("passkeys", "POST", { credential: attacker.create(options.body.challenge as string), password: `guess-${i}` }, member);
    assert.equal(guess.status, 403);
  }
  // Locked now: even the right password is refused, and no key was added.
  const options = await call("passkeys/options", "POST", {}, member);
  const right = await call("passkeys", "POST", { credential: attacker.create(options.body.challenge as string), password: "person-password-1" }, member);
  assert.equal(right.status, 429);
  assert.equal((await call("passkeys", "GET", undefined, member)).body.count, 0);
});

test("admin change needs quorum: an offboarded admin's earlier vote no longer counts", async (t) => {
  const directory = state(t);
  const naman = signIn(directory, ["security_admin"]);
  const priya = signIn(directory, ["security_admin"]);
  const lena = signIn(directory, ["security_admin"]);
  signIn(directory, ["viewer"]);
  const call = consoleCall(directory);
  const lenaKey = await addPasskey(call, lena);
  const everyone = await people(call, naman);
  const viewerId = everyone.find((p) => p.roles.includes("viewer"))!.user_id;
  const namanId = ((await call("session", "GET", undefined, naman)).body.principal as { user_id: string }).user_id;
  const proposed = await call("admin-changes", "POST", { kind: "role", user_id: viewerId, roles: ["security_admin"], vaults: ["*"] }, naman);
  assert.equal(proposed.body.status, "pending");
  const id = proposed.body.change_id as string;
  // Priya offboards Naman, the proposer, after he voted.
  assert.equal((await call(`people/${namanId}/disable`, "POST", {}, priya)).status, 200);
  const challenge = await call(`admin-changes/${id}/challenge`, "POST", {}, lena);
  const approved = await call(`admin-changes/${id}/approve`, "POST", { credential: lenaKey.get(challenge.body.challenge as string) }, lena);
  assert.equal(approved.status, 200, JSON.stringify(approved.body));
  assert.equal(approved.body.status, "pending", "Naman's vote no longer counts, so one more admin must approve");
  assert.ok(!(await people(call, priya)).find((p) => p.user_id === viewerId)!.roles.includes("security_admin"));
});

test("offboarded member's passkey refused: retiring their custody approval key needs an admin and an offboarded person", async (t) => {
  const directory = state(t);
  const admin = signIn(directory, ["security_admin"]);
  const viewer = signIn(directory, ["viewer"]);
  const approver = signIn(directory, ["business_approver"]);
  const call = consoleCall(directory);
  const approverId = ((await call("session", "GET", undefined, approver)).body.principal as { user_id: string }).user_id;
  const env = { OIC_CONSOLE_CUSTODY_ORIGIN: "http://127.0.0.1:1", OIC_CONSOLE_CUSTODY_TOKEN: "t", OIC_CONSOLE_STATE_DIR: directory };
  const retire = (cookie: string) =>
    handleCustody(
      new Request("http://localhost:4174/custody-api/v1/approval-credentials/retirements", {
        method: "POST",
        headers: { host: "localhost:4174", "x-oic-console": "1", "content-type": "application/json", cookie },
        body: JSON.stringify({ person_id: approverId, reason: "offboarded" }),
      }),
      env,
    );
  assert.equal((await retire(viewer)).status, 403, "only people.manage may propose a retirement");
  assert.equal((await retire(admin)).status, 409, "the person must be offboarded in the console first");
  assert.equal((await call(`people/${approverId}/disable`, "POST", {}, admin)).status, 200);
  // Offboarded: the console's checks pass and the request goes upstream
  // (unreachable here, so the outcome is reported unknown).
  const forwarded = await retire(admin);
  assert.ok(![403, 409, 400].includes(forwarded.status), String(forwarded.status));
});
