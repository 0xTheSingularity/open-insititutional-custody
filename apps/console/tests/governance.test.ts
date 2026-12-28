// Emergency freeze and lift, policy draft proposals, webhook subscriptions
// and identical-bytes rebroadcast through the real console routes and
// custody bridge, against a fake loopback custody API. The custody side
// (responder signature, unfreeze hash, quarantine) runs in
// `services/api/tests/governance.rs` and `http_flow.rs`.
// Verify: `npm test -- --test-name-pattern "freeze|draft|webhook|rebroadcast"` from `apps/console`.
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { handle } from "../src/lib/server";
import { handleCustody } from "../src/lib/custody-server";
import { SoftPasskey } from "./passkey";
import { signIn } from "./session";

type Seen = { method: string; url: string; auth: string; body: unknown };
const catalog = JSON.parse(readFileSync(new URL("./fixtures/testnet-catalog.json", import.meta.url), "utf8")) as {
  policy: { policy_epoch: number; rules: { rule_id: string; max_amount_per_operation: string }[] };
  vaults: { vault_id: string }[];
};
const vault = catalog.vaults[0].vault_id;

async function world(t: TestContext) {
  const seen: Seen[] = [];
  const fake = {
    freezes: [] as unknown[],
    drill: { status: 409, body: { code: "POLICY_DENIED", detail: "the lost participant signed this transfer" } as unknown },
    rebroadcast: { status: 200, body: { signed: { chain_tx_id: "0xabc", signed_bytes: "0x01" }, attempts: [] } as unknown },
    inventory: "[]",
    trust: null as null | { status: number; body: unknown },
  };
  const server = createServer(async (request, response) => {
    let raw = "";
    for await (const chunk of request) raw += chunk;
    const body = raw ? JSON.parse(raw) : null;
    // Every proposal asks who signs; here the custody service itself does.
    if (request.url === "/local/v1/admin-people") return void response.setHeader("content-type", "application/json").end('{"server_signs":true}');
    seen.push({ method: request.method!, url: request.url!, auth: String(request.headers.authorization), body });
    response.setHeader("content-type", "application/json");
    const url = request.url!;
    if (url === "/local/v1/catalog") return response.end(JSON.stringify(catalog));
    if (url === "/v1/freezes") return response.end(JSON.stringify(fake.freezes));
    if (url === `/local/v1/vaults/${vault}/freeze` || url === "/local/v1/halt") {
      const scope = url === "/local/v1/halt" ? "global" : { vault: { vault_id: vault } };
      fake.freezes.push({ scope, at_commit_sequence: 40 + fake.freezes.length, by: "local-freeze-responder", reason: body.reason, unfreeze_hash: "ee".repeat(32) });
      return response.end(JSON.stringify({ scope, commit_sequence: 40 + fake.freezes.length - 1, unfreeze_hash: "ee".repeat(32) }));
    }
    if (url === `/local/v1/vaults/${vault}/unfreeze`) {
      fake.freezes = [];
      return response.end("51");
    }
    if (url === "/v1/policies/proposals")
      return response.end(JSON.stringify({ proposal_id: "cfg-0123456789ab", change: { policy: { bundle: body } }, state: "pending_approvals", signatures: [] }));
    if (url === "/v1/api-credentials/proposals")
      return response.end(JSON.stringify({ proposal_id: "cfg-c0ffee0123456789", change: { api_credential: { change: { ...body, revoke: false } } }, state: "pending_approvals", signatures: [] }));
    const revocation = /^\/v1\/api-credentials\/([^/]+)\/revocations$/.exec(url ?? "");
    if (revocation)
      return response.end(JSON.stringify({ proposal_id: "cfg-dead0123456789ab", change: { api_credential: { change: { credential_id: decodeURIComponent(revocation[1]), scopes: ["read"], vaults: [vault], reason: body.reason, revoke: true } } }, state: "pending_approvals", signatures: [] }));
    if (url === "/v1/api-credentials" && request.method === "GET") return response.end(fake.inventory);
    if (url === "/v1/configuration-proposals/cfg-beef00123456789a")
      return response.end(JSON.stringify({ proposal_id: "cfg-beef00123456789a", change: { wallet: { wallet: { vault_id: vault }, key: {} } }, state: "pending_approvals", signatures: [] }));
    if (url === "/v1/configuration-proposals/cfg-e0011e0123456789")
      return response.end(JSON.stringify({ proposal_id: "cfg-e0011e0123456789", change: { enrollment: { enrollment: { enrollment_epoch: 3 }, min_signatures: 3 } }, diff: { direction: "narrowing", entries: [{ path: "administrative_signatures", before: "2 signatures", after: "at least 3 signatures", widens: false }] }, state: "pending_approvals", signatures: [] }));
    if (url === "/v1/configuration-proposals/cfg-0123456789ab")
      return response.end(JSON.stringify({ proposal_id: "cfg-0123456789ab", change: { policy: { bundle: {} } }, state: "pending_approvals", signatures: [] }));
    if (url === "/v1/recovery-drills" && request.method === "GET") return response.end("[]");
    if (url === "/v1/signer-trust" && fake.trust) {
      response.statusCode = fake.trust.status;
      return response.end(JSON.stringify(fake.trust.body));
    }
    if (url === "/v1/configuration-proposals/cfg-7275737430303032")
      return response.end(JSON.stringify({ proposal_id: "cfg-7275737430303032", change: { signer_trust: { config: { config_epoch: 2 } } }, diff: { direction: "widening", entries: [{ path: "governance.approvers[ops-2]", before: null, after: "treasury_approver", widens: true }] }, state: "pending_approvals", signatures: [] }));
    if (url === "/v1/signers") return response.end(JSON.stringify({ deployment: "fake", signers: [] }));
    if (url === "/v1/recovery-drills" && request.method === "POST") {
      response.statusCode = fake.drill.status;
      return response.end(JSON.stringify(fake.drill.body));
    }
    if (url === "/v1/webhooks" && request.method === "GET") return response.end("[]");
    if (url === "/v1/webhooks") return response.end(JSON.stringify({ ...body, acknowledged_sequence: body.after_sequence, active: true }));
    if (url === "/v1/operations/fam-1/rebroadcast") {
      response.statusCode = fake.rebroadcast.status;
      return response.end(JSON.stringify(fake.rebroadcast.body));
    }
    response.statusCode = 404;
    response.end(JSON.stringify({ code: "NOT_FOUND", detail: "fake" }));
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => new Promise<void>((resolve) => { server.closeAllConnections(); server.close(() => resolve()); }));
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  const directory = mkdtempSync(join(tmpdir(), "oic-governance-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const env = {
    OIC_CONSOLE_CUSTODY_ORIGIN: `http://127.0.0.1:${address.port}`,
    OIC_CONSOLE_CUSTODY_TOKEN: "console-operator-bearer",
    OIC_CONSOLE_CUSTODY_READ_TOKEN: "console-read-bearer",
    OIC_CONSOLE_CUSTODY_ADMIN_TOKEN: "console-admin-bearer",
    OIC_CONSOLE_CUSTODY_AUDIT_TOKEN: "console-audit-bearer",
    OIC_CONSOLE_STATE_DIR: directory,
  };
  // Console routes read the custody catalog through process.env.
  const saved = { ...process.env };
  Object.assign(process.env, env);
  t.after(() => {
    for (const key of Object.keys(process.env)) if (!(key in saved)) delete process.env[key];
    Object.assign(process.env, saved);
  });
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
    return { status: response.status, body: (await response.json()) as Record<string, any> };
  };
  const approveWith = async (cookie: string, changeId: string) => {
    const key = new SoftPasskey();
    const options = await consoleCall("passkeys/options", cookie, "POST", {});
    assert.equal((await consoleCall("passkeys", cookie, "POST", { credential: key.create(options.body.challenge), password: "person-password-1" })).status, 201);
    const challenge = await consoleCall(`admin-changes/${changeId}/challenge`, cookie, "POST", {});
    return consoleCall(`admin-changes/${changeId}/approve`, cookie, "POST", { credential: key.get(challenge.body.challenge) });
  };
  return { seen, fake, directory, custody, consoleCall, approveWith };
}

test("a freeze applies at once for an admin; lifting needs a second admin's passkey for exactly that freeze", async (t) => {
  const { seen, fake, directory, custody, consoleCall, approveWith } = await world(t);
  const naman = signIn(directory, ["security_admin"]);
  const priya = signIn(directory, ["security_admin"]);
  const lena = signIn(directory, ["treasury_operator"]);

  assert.equal((await custody(`freezes/vaults/${vault}`, lena, "POST", { reason: "incident" })).status, 403, "a proposer cannot freeze");
  assert.equal((await custody(`freezes/vaults/${vault}`, naman, "POST", { reason: " " })).status, 422, "a reason is required");
  const frozen = await custody(`freezes/vaults/${vault}`, naman, "POST", { reason: "key compromise suspected" });
  assert.equal(frozen.status, 200, JSON.stringify(frozen.body));
  assert.deepEqual([seen.at(-1)!.auth, seen.at(-1)!.body], ["Bearer console-admin-bearer", { reason: "key compromise suspected" }]);
  assert.equal(frozen.body.commit_sequence, 40);

  // Everyone with funds access sees what is frozen, through the read bearer.
  const listed = await custody("freezes", lena);
  assert.equal(listed.status, 200);
  assert.equal(seen.at(-1)!.auth, "Bearer console-read-bearer");
  assert.equal(((listed.body as unknown as { reason: string }[])[0]).reason, "key compromise suspected");

  // Lifting before the quorum is refused and sends nothing upstream.
  assert.equal((await custody(`freezes/vaults/${vault}/lift`, naman, "POST")).status, 409);
  assert.equal((await custody(`freezes/vaults/${vault}/lift-request`, lena, "POST")).status, 403);
  const requested = await custody(`freezes/vaults/${vault}/lift-request`, naman, "POST");
  assert.equal(requested.status, 201, JSON.stringify(requested.body));
  const change = requested.body.change as { change_id: string; status: string; required: number; action: { at_commit_sequence: number } };
  assert.deepEqual([change.status, change.required, change.action.at_commit_sequence], ["pending", 2, 40]);
  assert.equal((await custody(`freezes/vaults/${vault}/lift`, naman, "POST")).status, 409, "the proposer alone cannot lift");

  // A newer freeze of the same vault is not lifted by approvals for the old one.
  fake.freezes = [{ scope: { vault: { vault_id: vault } }, at_commit_sequence: 45, by: "local-freeze-responder", reason: "again", unfreeze_hash: "ff".repeat(32) }];
  const approved = await approveWith(priya, change.change_id);
  assert.equal(approved.body.status, "applied", JSON.stringify(approved.body));
  assert.equal((await custody(`freezes/vaults/${vault}/lift`, priya, "POST")).status, 409, "approvals name commit 40, not 45");
  assert.ok(!seen.some((s) => s.url.endsWith("/unfreeze")), "nothing was lifted");

  fake.freezes = [{ scope: { vault: { vault_id: vault } }, at_commit_sequence: 40, by: "local-freeze-responder", reason: "key compromise suspected", unfreeze_hash: "ee".repeat(32) }];
  const lifted = await custody(`freezes/vaults/${vault}/lift`, priya, "POST");
  assert.deepEqual([lifted.status, lifted.body.commit_sequence], [200, 51], JSON.stringify(lifted.body));
  // The signing helper is told which freeze was approved, so it cannot sign a renewed one.
  assert.deepEqual(seen.find((s) => s.url.endsWith("/unfreeze"))!.body, { at_commit_sequence: 40 });
  const actions = ((await consoleCall("audit?action=freeze", naman)).body.records as { action: string }[]).map((r) => r.action);
  for (const action of ["freeze.vault", "freeze.committed", "freeze.lift_quorum", "freeze.lift", "freeze.lifted"]) assert.ok(actions.includes(action), `${action} in ${actions}`);
});

test("a policy draft is proposed as the next epoch through the admin quorum; a stale base or unsaved change is refused", async (t) => {
  const { seen, custody, consoleCall, directory } = await world(t);
  const naman = signIn(directory, ["security_admin"]);
  signIn(directory, ["security_admin"]);
  const draft = await consoleCall("policy-drafts", naman, "POST", { title: "Raise EVM limit" });
  assert.equal(draft.status, 201, JSON.stringify(draft.body));
  const raised = { ...draft.body.content, rules: [{ ...draft.body.content.rules[0], max_amount_per_operation: "20000000000000000000" }, ...draft.body.content.rules.slice(1)] };
  assert.equal((await consoleCall(`policy-drafts/${draft.body.draft_id}`, naman, "PUT", { content: raised, base_revision: 1 })).status, 200);

  // A draft from an older epoch is stale and nothing is sent.
  catalog.policy.policy_epoch += 1;
  const stale = await custody(`policy-drafts/${draft.body.draft_id}/propose`, naman, "POST");
  catalog.policy.policy_epoch -= 1;
  assert.equal(stale.status, 409);
  assert.match(String(stale.body.error), /Stale base/);
  assert.ok(!seen.some((s) => s.url === "/v1/policies/proposals"));

  const proposed = await custody(`policy-drafts/${draft.body.draft_id}/propose`, naman, "POST");
  assert.equal(proposed.status, 201, JSON.stringify(proposed.body));
  const sent = seen.find((s) => s.url === "/v1/policies/proposals")!.body as { policy_epoch: number; administrative_signatures: unknown[]; rules: { max_amount_per_operation: string }[] };
  assert.deepEqual([sent.policy_epoch, sent.administrative_signatures, sent.rules[0].max_amount_per_operation], [catalog.policy.policy_epoch + 1, [], "20000000000000000000"]);
  const change = proposed.body.change as { status: string; action: { kind: string; proposal_id: string } };
  assert.deepEqual([change.status, change.action.kind, change.action.proposal_id], ["pending", "custody", "cfg-0123456789ab"]);

  const saved = (await consoleCall("policy-drafts", naman)).body as unknown as { status: string; proposal_id: string }[];
  assert.deepEqual([saved[0].status, saved[0].proposal_id], ["proposed", "cfg-0123456789ab"]);
  assert.equal((await consoleCall(`policy-drafts/${draft.body.draft_id}`, naman, "PUT", { content: raised, base_revision: 3 })).status, 409, "a proposed draft is frozen");
  assert.equal((await custody(`policy-drafts/${draft.body.draft_id}/propose`, naman, "POST")).status, 409, "proposed once");
});

test("webhook subscriptions go through the audit bearer and only admins subscribe", async (t) => {
  const { seen, custody, directory } = await world(t);
  const naman = signIn(directory, ["security_admin"]);
  const auditor = signIn(directory, ["auditor"]);
  assert.equal((await custody("webhooks", auditor)).status, 200, "an auditor reads delivery health");
  assert.equal(seen.at(-1)!.auth, "Bearer console-audit-bearer");
  const body = { subscription_id: "erp", url: "https://erp.example/hooks", kinds: ["operation_state_changed"], after_sequence: 12, extra: "dropped" };
  assert.equal((await custody("webhooks", auditor, "POST", body)).status, 403);
  assert.equal((await custody("webhooks", naman, "POST", body, { OIC_CONSOLE_CUSTODY_AUDIT_TOKEN: undefined })).status, 503);
  assert.equal((await custody("webhooks", naman, "POST", { ...body, kinds: ["DROP TABLE"] })).status, 422);
  const made = await custody("webhooks", naman, "POST", body);
  assert.equal(made.status, 200, JSON.stringify(made.body));
  assert.deepEqual(seen.at(-1)!.body, { subscription_id: "erp", url: "https://erp.example/hooks", kinds: ["operation_state_changed"], after_sequence: 12 });
});

test("rebroadcast needs the operation role, and a refusal says the bytes were not sent again", async (t) => {
  const { seen, fake, custody, directory } = await world(t);
  const lena = signIn(directory, ["treasury_operator"]);
  const ravi = signIn(directory, ["viewer"]);
  assert.equal((await custody("operations/fam-1/rebroadcast", ravi, "POST")).status, 403);
  const ok = await custody("operations/fam-1/rebroadcast", lena, "POST");
  assert.equal(ok.status, 200, JSON.stringify(ok.body));
  assert.equal(seen.at(-1)!.auth, "Bearer console-operator-bearer");
  fake.rebroadcast = { status: 409, body: { code: "ISSUANCE_UNCERTAIN", detail: "quarantined: rpc-b says otherwise" } };
  const refused = await custody("operations/fam-1/rebroadcast", lena, "POST");
  assert.equal(refused.status, 409);
  assert.equal(refused.body.outcome_unknown, false);
  assert.match(String(refused.body.error), /quarantined\. The signed bytes were not sent again/);
  assert.doesNotMatch(String(refused.body.error), /rpc-b/, "backend detail is never reflected");
});

test("an API credential is proposed from a browser-generated token hash through the admin quorum", async (t) => {
  const { seen, fake, custody, directory } = await world(t);
  const naman = signIn(directory, ["security_admin"]);
  const auditor = signIn(directory, ["auditor"]);
  const body = { credential_id: "settlement-bot", token_hash: "ab".repeat(32), scopes: ["read"], vaults: [vault], expires_at: Math.floor(Date.now() / 1000) + 86400, reason: "settlement report" };
  assert.equal((await custody("api-credentials/proposals", auditor, "POST", body)).status, 403, "an auditor reads, never enrolls");
  signIn(directory, ["security_admin"]);
  assert.equal((await custody("api-credentials/proposals", naman, "POST", { ...body, token_hash: "oic_secret_token" })).status, 422, "only a hash is accepted, never a token");
  assert.equal((await custody("api-credentials/proposals", naman, "POST", { ...body, scopes: ["administer"] })).status, 422, "administer stays with deployment credentials");
  assert.equal((await custody("api-credentials/proposals", naman, "POST", { ...body, expires_at: 1 })).status, 422);
  const made = await custody("api-credentials/proposals", naman, "POST", { ...body, extra: "dropped" });
  assert.equal(made.status, 201, JSON.stringify(made.body));
  assert.deepEqual([seen.at(-1)!.auth, seen.at(-1)!.body], ["Bearer console-admin-bearer", body]);
  const change = made.body.change as { status: string; summary: string; action: { kind: string; proposal_id: string } };
  assert.deepEqual([change.status, change.action.kind, change.action.proposal_id], ["pending", "custody", "cfg-c0ffee0123456789"]);
  assert.match(change.summary, /settlement-bot \(read\)/);

  // An id the API enrolled outside the console can still be revoked here.
  const revoked = await custody(`api-credentials/${encodeURIComponent("Reports.V2")}/revocations`, naman, "POST", { reason: "report retired" });
  assert.equal(revoked.status, 201, JSON.stringify(revoked.body));
  assert.equal(seen.at(-1)!.url, "/v1/api-credentials/Reports.V2/revocations");

  // The inventory spans every vault, so a member scoped to some vaults cannot read it.
  assert.equal((await custody("api-credentials", auditor)).status, 200);
  const scoped = signIn(directory, ["auditor"], [vault]);
  assert.equal((await custody("api-credentials", scoped)).status, 403);
  fake.inventory = "<html>proxy error</html>";
  assert.equal((await custody("api-credentials", auditor)).status, 502, "an unreadable inventory is not shown as empty");

  // Custody checks proposal reads against the every-vault admin bearer, so the
  // console applies the member's vault scope itself.
  assert.equal((await custody("configuration-proposals/cfg-beef00123456789a", scoped)).status, 200, "a wallet proposal in the member's vault");
  assert.equal((await custody("configuration-proposals/cfg-0123456789ab", scoped)).status, 403, "a policy governs every vault");
  assert.equal((await custody("configuration-proposals/cfg-0123456789ab", auditor)).status, 200);
  // #113's enrollment re-sign governs every vault and is signed through the custody API, not the console quorum.
  const resign = await custody("configuration-proposals/cfg-e0011e0123456789", auditor);
  assert.equal((resign.body.change as { enrollment: { min_signatures: number } }).enrollment.min_signatures, 3);
  assert.equal((await custody("configuration-proposals/cfg-e0011e0123456789", scoped)).status, 403);
  assert.equal((await custody("configuration-proposals/cfg-e0011e0123456789/reopen", naman, "POST")).status, 409);
});

test("signers are status for everyone; a drill refusal explains the checks", async (t) => {
  const { seen, custody, directory } = await world(t);
  const lena = signIn(directory, ["treasury_operator"]);
  const operator = signIn(directory, ["domain_operator"]);
  assert.equal((await custody("signers", lena)).status, 200);
  assert.equal(seen.at(-1)!.auth, "Bearer console-read-bearer");
  assert.equal((await custody("recovery-drills", operator)).status, 200, "drills are read through the read bearer");
  assert.equal(seen.at(-1)!.auth, "Bearer console-read-bearer");
  const scoped = signIn(directory, ["viewer"], [vault]);
  assert.equal((await custody("signers", scoped)).status, 200, "the roster is institution-wide status");
  assert.equal((await custody("recovery-drills", scoped)).status, 403, "a member scoped to some vaults cannot read drills from every vault");
  const drill = { intent_id: "drill-pay", lost_participant: "solana-2", note: "one signer halted" };
  assert.equal((await custody("recovery-drills", lena, "POST", drill)).status, 403);
  const refused = await custody("recovery-drills", operator, "POST", { ...drill, failure_class: "authority_restore" });
  assert.equal(refused.status, 409);
  assert.match(String(refused.body.error), /halted by its domain before the transfer was released/);
  assert.equal((seen.at(-1)!.body as { failure_class: string }).failure_class, "one_permitted_signer_loss", "only the checkable class is sent");
});

test("signer trust is read for every vault; a missing route or config is explained; its proposals open a console quorum", async (t) => {
  const { seen, fake, custody, directory } = await world(t);
  const naman = signIn(directory, ["security_admin"]);
  signIn(directory, ["security_admin"]);
  const missing = await custody("signer-trust", naman);
  assert.equal(missing.status, 404);
  assert.match(String(missing.body.error), /does not expose signer trust governance/);
  fake.trust = { status: 400, body: { code: "UNSUPPORTED_CAPABILITY", detail: "no signer trust installed" } };
  assert.match(String((await custody("signer-trust", naman)).body.error), /has not installed a signer trust configuration/);
  fake.trust = { status: 200, body: { current: { config_epoch: 1 }, pending: [] } };
  assert.equal((await custody("signer-trust", naman)).status, 200);
  assert.equal(seen.at(-1)!.auth, "Bearer console-read-bearer");
  const scoped = signIn(directory, ["viewer"], [vault]);
  assert.equal((await custody("signer-trust", scoped)).status, 403, "signer trust names approvers from every vault");
  const opened = await custody("configuration-proposals/cfg-7275737430303032/reopen", naman, "POST");
  assert.equal(opened.status, 200, JSON.stringify(opened.body));
  const change = opened.body.change as { action: { proposal_id: string }; summary: string };
  assert.equal(change.action.proposal_id, "cfg-7275737430303032");
  assert.equal(change.summary, "Signer trust epoch 2 (widens): governance.approvers[ops-2]");
});
