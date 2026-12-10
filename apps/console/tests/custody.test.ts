// The custody bridge (`src/lib/custody-server.ts`) against a fake loopback
// custody API: exact JSON, idempotency, refusals, and no blind retries.
// Run with `npm test` from `apps/console`.
import assert from "node:assert/strict";
import {
  createServer,
  type IncomingMessage,
  type ServerResponse,
} from "node:http";
import { once } from "node:events";
import { test, type TestContext } from "node:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { handleCustody } from "../src/lib/custody-server";
import { superWalletUpstream } from "../src/lib/super-wallet-server";
import { signIn, userIdOf } from "./session";

async function backend(
  t: TestContext,
  respond: (request: IncomingMessage, response: ServerResponse) => void,
) {
  const server = createServer(respond);
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(
    () =>
      new Promise<void>((resolve, reject) => {
        server.close((error) => (error ? reject(error) : resolve()));
        server.closeAllConnections();
      }),
  );
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  const state = mkdtempSync(join(tmpdir(), "oic-custody-"));
  t.after(() => rmSync(state, { recursive: true, force: true }));
  const cookie = signIn(state);
  const env = {
    OIC_CONSOLE_CUSTODY_ORIGIN: `http://127.0.0.1:${address.port}`,
    OIC_CONSOLE_CUSTODY_TOKEN: "test-only-console-capability",
    OIC_CONSOLE_STATE_DIR: state,
  };
  const call = (
    path: string,
    method = "GET",
    body?: string,
    headers: Record<string, string> = {},
    overrides: Record<string, string> = {},
  ) =>
    handleCustody(
      new Request(`http://localhost:4174/custody-api/v1/${path}`, {
        method,
        headers: {
          host: "localhost:4174",
          "x-oic-console": "1",
          "content-type": "application/json",
          cookie,
          ...headers,
        },
        body,
      }),
      { ...env, ...overrides },
    );
  return { call, env, state, cookie, proposer: userIdOf(state, cookie) };
}

test("local custody bridge preserves exact request/response JSON and stable idempotency", async (t) => {
  let exact = "";
  const { call, cookie, proposer } = await backend(t, async (request, response) => {
    assert.equal(
      request.headers.authorization,
      "Bearer test-only-console-capability",
    );
    assert.equal(request.headers.cookie, undefined);
    if (request.method === "POST") {
      let body = "";
      for await (const chunk of request) body += chunk;
      assert.equal(body, exact);
      assert.equal(request.headers["idempotency-key"], "persisted-intent-042");
      assert.equal(request.url, "/v1/intents");
    } else {
      assert.ok(
        [
          "/local/v1/catalog",
          "/local/v1/status",
          "/local/v1/intents",
          "/v1/intents/intent-042/preview",
          "/v1/operations/family-042/evidence",
          "/v1/wallets/evm-wallet/balances",
          "/v1/events?after=9007199254740993&limit=1000",
          "/v1/export",
        ].includes(request.url!),
      );
    }
    response.writeHead(200, {
      "content-type": "application/json",
      "set-cookie": "upstream-secret=must-not-reach-browser",
      "x-private": "must-not-reach-browser",
    });
    response.end(exact);
  });
  exact = `{"sequence":9007199254740993,"amount":"125000000000000001","proposer_credential_id":"${proposer}"}`;
  for (const path of [
    "catalog",
    "status",
    "intents",
    "intents/intent-042/preview",
    "operations/family-042/evidence",
    "wallets/evm-wallet/balances",
    "events?after=9007199254740993&limit=1000",
    "export",
  ]) {
    const response = await call(path, "GET", undefined, {
      authorization: "Bearer caller-cannot-select-authority",
      cookie: `browser-session=not-an-api-credential; ${cookie}`,
    });
    assert.equal(response.status, 200);
    assert.equal(await response.text(), exact);
    assert.equal(response.headers.get("cache-control"), "no-store");
    assert.equal(response.headers.get("set-cookie"), null);
    assert.equal(response.headers.get("x-private"), null);
    if (path === "export")
      assert.match(response.headers.get("content-disposition")!, /attachment/);
  }
  const created = await call("intents", "POST", exact, {
    "idempotency-key": "persisted-intent-042",
  });
  assert.equal(created.status, 200);
  assert.equal(await created.text(), exact);
});

test("samples, forbidden authority, remote origins and CSRF never reach the custody service", async (t) => {
  let reached = false;
  const { call } = await backend(t, (_request, response) => {
    reached = true;
    response.writeHead(200, { "content-type": "application/json" });
    response.end("{}");
  });
  for (const path of [
    "controls",
    "../local/v1/controls",
    "intents/i/approvals",
    "admin",
    "catalog/../controls",
  ]) {
    assert.equal((await call(path, "POST")).status, 404);
  }
  const forbiddenHeaders: Record<string, string>[] = [
    { host: "intruder.example:4174" },
    { origin: "https://intruder.example" },
    { origin: "null" },
    { "sec-fetch-site": "cross-site" },
    { "x-oic-console": "" },
  ];
  for (const headers of forbiddenHeaders) {
    assert.equal(
      (await call("intents/i/submit", "POST", undefined, headers)).status,
      403,
    );
  }
  assert.equal(
    (await call("catalog", "GET", undefined, {}, { OIC_CONSOLE_DEMO: "1" }))
      .status,
    403,
  );
  assert.equal(
    (await call("catalog", "GET", undefined, {}, { VERCEL: "1" })).status,
    403,
  );
  for (const origin of [
    "https://public.example",
    "http://localhost:8787",
    "http://127.0.0.1:8787/unexpected",
    "http://user:password@127.0.0.1:8787",
    "http://127.0.0.1:8787/?redirect=remote",
  ]) {
    assert.equal(
      (
        await call(
          "catalog",
          "GET",
          undefined,
          {},
          { OIC_CONSOLE_CUSTODY_ORIGIN: origin },
        )
      ).status,
      503,
    );
  }
  const absent = await call(
    "catalog",
    "GET",
    undefined,
    {},
    { OIC_CONSOLE_CUSTODY_TOKEN: "" },
  );
  assert.equal(absent.status, 503);
  assert.equal(reached, false);
});

test("failed or ambiguous submission is not retried, redirected, or presented as a safe replacement", async (t) => {
  let redirected = false;
  let submissions = 0;
  const target = await backend(t, (_request, response) => {
    redirected = true;
    response.end("must not follow");
  });
  const { call, proposer } = await backend(t, (request, response) => {
    submissions++;
    if (request.url === "/v1/intents/redirect/submit") {
      response.writeHead(307, {
        location: `${target.env.OIC_CONSOLE_CUSTODY_ORIGIN}/steal`,
      });
      response.end();
    } else if (request.url === "/v1/intents/disconnected/submit") {
      request.socket.destroy();
    } else if (request.url === "/v1/intents/malformed/submit") {
      response.writeHead(200, { "content-type": "application/json" });
      response.end("{partial-json");
    } else if (request.url === "/v1/intents/denied/submit") {
      response.writeHead(409, { "content-type": "application/json" });
      response.end(
        JSON.stringify({
          code: "POLICY_DENIED",
          detail: "[EvidenceStale]; stale evidence cannot be refreshed",
        }),
      );
    } else if (request.url === "/v1/intents" && request.method === "POST") {
      response.writeHead(400, { "content-type": "application/json" });
      response.end(
        JSON.stringify({ code: "INVALID_REQUEST", detail: "secret-diag" }),
      );
    } else if (request.url === "/v1/intents/budget/submit") {
      // BUDGET_EXCEEDED on submit comes from the reserve step after the
      // Dispatching transition, so the console must not call it definitive.
      response.writeHead(409, { "content-type": "application/json" });
      response.end(
        JSON.stringify({ code: "BUDGET_EXCEEDED", detail: "private reserve diagnostic" }),
      );
    } else {
      response.writeHead(409, { "content-type": "application/json" });
      response.end(
        JSON.stringify({
          code: "ISSUANCE_UNCERTAIN",
          detail: "private backend diagnostic",
        }),
      );
    }
  });
  for (const id of ["uncertain", "redirect", "disconnected", "malformed"]) {
    const response = await call(`intents/${id}/submit`, "POST");
    assert.equal(response.status, id === "uncertain" ? 409 : 502);
    const body = await response.json();
    assert.equal(body.outcome_unknown, true);
    assert.match(body.error, /Inspect the existing intent and operation/);
    assert.doesNotMatch(
      JSON.stringify(body),
      /private backend diagnostic|test-only-console-capability|steal/,
    );
  }
  // A submit error names the backend code with a console-authored meaning,
  // but stays an unknown outcome (a signature may already exist) and never
  // reflects the backend's detail text.
  const denied = await call("intents/denied/submit", "POST");
  assert.equal(denied.status, 409);
  const deniedBody = await denied.json();
  assert.equal(deniedBody.outcome_unknown, true);
  assert.match(deniedBody.error, /POLICY_DENIED/);
  assert.match(deniedBody.error, /Inspect the existing intent and operation/);
  assert.doesNotMatch(JSON.stringify(deniedBody), /EvidenceStale/);
  const budget = await call("intents/budget/submit", "POST");
  assert.equal(budget.status, 409);
  const budgetBody = await budget.json();
  assert.equal(budgetBody.outcome_unknown, true);
  assert.match(budgetBody.error, /BUDGET_EXCEEDED/);
  assert.match(budgetBody.error, /Inspect the existing intent and operation/);
  assert.doesNotMatch(JSON.stringify(budgetBody), /private reserve diagnostic/);
  // Only a create rejection is definitive: the code is named, the authored
  // meaning is shown, the backend detail is not reflected.
  const rejectedCreate = await call(
    "intents",
    "POST",
    JSON.stringify({ intent_id: "x", proposer_credential_id: proposer }),
    { "idempotency-key": "rejected-create-1" },
  );
  assert.equal(rejectedCreate.status, 400);
  const createBody = await rejectedCreate.json();
  assert.equal(createBody.outcome_unknown, false);
  assert.match(createBody.error, /INVALID_REQUEST/);
  assert.match(createBody.error, /No intent was created/);
  assert.doesNotMatch(JSON.stringify(createBody), /secret-diag/);
  assert.equal(submissions, 7);
  assert.equal(redirected, false);
});

test("creation and replay validate both sides of request limits without rounding event cursors", async (t) => {
  let reached = 0;
  const { call, proposer } = await backend(t, async (request, response) => {
    reached++;
    for await (const _chunk of request) {
      /* consume the bounded request */
    }
    response.writeHead(200, { "content-type": "application/json" });
    response.end("{}");
  });
  for (const path of [
    "events?after=18446744073709551616",
    "events?after=-1",
    "events?after=01",
    "events?limit=0",
    "events?limit=1001",
    "events?limit=1&limit=2",
    "events?upstream=http://intruder.example",
    "catalog?token=not-forwarded",
  ]) {
    assert.equal((await call(path)).status, 400);
  }
  assert.equal((await call("intents", "POST", "{}")).status, 400);
  const headers = { "idempotency-key": "one-intent-only" };
  for (const body of ["", "null", "[]", "{not-json"]) {
    assert.equal((await call("intents", "POST", body, headers)).status, 400);
  }
  assert.equal(
    (
      await call("intents", "POST", "{}", {
        ...headers,
        "content-type": "text/plain",
      })
    ).status,
    415,
  );
  assert.equal((await call("intents/i/submit", "POST", "{}")).status, 400);
  const named = `"proposer_credential_id":"${proposer}",`;
  const exact = `{${named}"value":"${"x".repeat(1024 * 1024 - 12 - named.length)}"}`;
  assert.equal(Buffer.byteLength(exact), 1024 * 1024);
  assert.equal(
    (await call("intents", "POST", exact + " ", headers)).status,
    413,
  );
  assert.equal(reached, 0);
  assert.equal((await call("intents", "POST", exact, headers)).status, 200);
  assert.equal(
    (await call("events?after=18446744073709551615&limit=1")).status,
    200,
  );
  assert.equal(reached, 2);
});

test("super wallet routes: exact upstream paths, relay on transfer.propose, writes fail closed", async (t) => {
  const root = "ab".repeat(32);
  const seen: { url: string; auth: string; body: string }[] = [];
  const { call, state } = await backend(t, async (request, response) => {
    let body = "";
    for await (const chunk of request) body += chunk;
    seen.push({ url: request.url!, auth: request.headers.authorization!, body });
    if (request.url === `/v1/users/${"cd".repeat(32)}`) {
      response.writeHead(400, { "content-type": "application/json" });
      response.end(JSON.stringify({ code: "UNSUPPORTED_CAPABILITY", detail: "private desk detail" }));
      return;
    }
    response.writeHead(200, { "content-type": "application/json" });
    response.end(request.url!.includes("/sessions/") ? "null" : "[]");
  });
  const env = { OIC_CONSOLE_CUSTODY_READ_TOKEN: "read-only-bearer" };
  // Accepted reads and the device relay reach exactly these upstream paths.
  for (const [path, method, body, upstream, bearer] of [
    [`users/${root}`, "GET", undefined, `/v1/users/${root}`, "read-only-bearer"],
    ["user-networks/solana-frost-key", "GET", undefined, "/v1/user-networks/solana-frost-key", "read-only-bearer"],
    // Polling needs the operator bearer: the custody API wants `submit`.
    [`users/${root}/sessions`, "GET", undefined, `/v1/users/${root}/sessions`, "test-only-console-capability"],
    [`users/${root}/sessions/session-1`, "POST", '"aborted"', `/v1/users/${root}/sessions/session-1`, "test-only-console-capability"],
  ] as const) {
    const response = await call(path, method, body, {}, env);
    assert.equal(response.status, 200, path);
    const last = seen.at(-1)!;
    assert.equal(last.url, upstream);
    assert.equal(last.auth, `Bearer ${bearer}`);
    if (body) assert.equal(last.body, body);
  }
  // A failed read names the custody code (for the "no user desk" state)
  // but never reflects the backend's detail text.
  const noDesk = await call(`users/${"cd".repeat(32)}`);
  assert.equal(noDesk.status, 400);
  const noDeskBody = await noDesk.json();
  assert.equal(noDeskBody.code, "UNSUPPORTED_CAPABILITY");
  assert.doesNotMatch(JSON.stringify(noDeskBody), /private desk detail/);
  const reached = seen.length;

  // Every user write is allowlisted, but no #74 role holds
  // superwallet.manage, so each is refused before it is forwarded.
  for (const action of [
    "", "/passkeys", "/rotations", "/rotations/complete", "/rotations/cancel", "/network-delegation",
    "/recoveries", "/recoveries/cancel", "/recoveries/complete", "/escrow/requests",
    "/escrow/requests/cancel", "/escrow/requests/complete", "/escrow/withdraw", "/agent", "/agent/change", "/wallet",
  ]) {
    const path = action ? `users/${root}${action}` : "users";
    const response = await call(path, "POST", "{}");
    assert.equal(response.status, 403, path);
    assert.match((await response.json()).error, /superwallet\.manage/);
  }
  // Rejected siblings: unknown actions, wrong methods, malformed root ids.
  for (const [path, method] of [
    [`users/${root}/rotations/abort`, "POST"],
    [`users/${root}/escrow`, "POST"],
    [`users/${root}/agent/change/now`, "POST"],
    [`users/${root}/sessions/a/b`, "POST"],
    [`users/${root}/wallet`, "GET"],
    [`users/${root}/passkeys`, "GET"],
    [`users/${root.toUpperCase()}`, "GET"],
    [`users/${root.slice(2)}`, "GET"],
    ["users/..%2Fcontrols", "GET"],
    ["users", "GET"],
    ["user-networks/a/b", "GET"],
    ["user-networks/key", "POST"],
  ] as const) {
    assert.equal((await call(path, method, method === "POST" ? "{}" : undefined)).status, 404, `${method} ${path}`);
  }
  // The relay needs transfer.propose; super wallets need every vault.
  const viewer = signIn(state, ["viewer"]);
  assert.equal((await call(`users/${root}/sessions`, "GET", undefined, { cookie: viewer })).status, 403);
  assert.equal((await call(`users/${root}/sessions/s`, "POST", '"aborted"', { cookie: viewer })).status, 403);
  assert.equal((await call(`users/${root}`, "GET", undefined, { cookie: viewer })).status, 200);
  const scoped = signIn(state, ["treasury_operator"], ["operating"]);
  assert.equal((await call(`users/${root}/sessions`, "GET", undefined, { cookie: scoped })).status, 403);
  assert.equal(seen.length, reached + 1, "only the viewer's allowed read was forwarded");
});

test("super wallet upstream map: every write goes to /v1, the wallet to /local/v1", () => {
  const root = "ab".repeat(32);
  assert.equal(superWalletUpstream("users", "POST"), "/v1/users");
  for (const action of [
    "passkeys", "rotations", "rotations/complete", "rotations/cancel", "network-delegation", "recoveries",
    "recoveries/cancel", "recoveries/complete", "escrow/requests", "escrow/requests/cancel",
    "escrow/requests/complete", "escrow/withdraw", "agent", "agent/change",
  ])
    assert.equal(superWalletUpstream(`users/${root}/${action}`, "POST"), `/v1/users/${root}/${action}`);
  assert.equal(superWalletUpstream(`users/${root}/wallet`, "POST"), `/local/v1/users/${root}/wallet`);
  assert.equal(superWalletUpstream(`users/${root}/sessions/s%2F1`, "POST"), `/v1/users/${root}/sessions/s%2F1`);
  assert.equal(superWalletUpstream(`users/${root}/sessions/..`, "POST"), null);
});
