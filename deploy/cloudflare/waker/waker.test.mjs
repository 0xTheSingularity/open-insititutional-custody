import assert from "node:assert/strict";
import { test } from "node:test";
import waker from "./waker.js";

const env = {
  GCP_INSTANCE: "projects/p/zones/z/instances/i",
  GCP_PROVIDER: "projects/1/locations/global/workloadIdentityPools/w/providers/a",
};
const navigate = { "Cf-Access-Jwt-Assertion": "signed", "Sec-Fetch-Mode": "navigate" };

/** Runs one request with a fake wallet, Google sign-in and server. */
async function run(t, { wallet, status = "TERMINATED", start = 200, exchange = 200, headers = navigate, host = "wallet.test" }) {
  const calls = [];
  const service = (name) => ({
    async fetch(request) {
      calls.push(`${name} ${request.method} ${request.url} ${request.headers.get("X-Forwarded-Proto")}`);
      if (wallet === "down") throw new Error("no tunnel");
      return new Response("wallet", { status: wallet });
    },
  });
  t.mock.method(console, "error", () => {});
  t.mock.method(globalThis, "fetch", async (input, init = {}) => {
    const url = typeof input === "string" ? input : input.url;
    calls.push(`${init.method ?? "GET"} ${url}`);
    if (url === "https://sts.googleapis.com/v1/token") {
      const sent = JSON.parse(init.body);
      assert.equal(sent.subjectToken, "signed");
      assert.equal(sent.audience, `//iam.googleapis.com/${env.GCP_PROVIDER}`);
      return exchange === 200 ? Response.json({ access_token: "token" }) : Response.json({ error_description: "no" }, { status: exchange });
    }
    assert.equal(init.headers.Authorization, "Bearer token");
    if (url.endsWith("/start")) return new Response("{}", { status: start });
    assert.ok(url.startsWith("https://compute.googleapis.com/"), url);
    return Response.json({ status });
  });
  const bound = { ...env, APPROVER_HOST: "approve.wallet.test", CONSOLE: service("console"), APPROVER: service("approver") };
  const reply = await waker.fetch(new Request(`https://${host}/overview?a=1`, { headers }), bound);
  return { reply, text: await reply.text(), started: calls.some((c) => c.startsWith("POST https://compute")), calls };
}

test("waker: a running wallet is passed through untouched", async (t) => {
  for (const wallet of [200, 404, 500, 503]) {
    const { reply, text, calls } = await run(t, { wallet });
    assert.equal(reply.status, wallet);
    assert.equal(text, "wallet");
    assert.deepEqual(calls, ["console GET http://wallet.test/overview?a=1 https"]);
    t.mock.restoreAll();
  }
  const { calls } = await run(t, { wallet: 200, host: "approve.wallet.test" });
  assert.deepEqual(calls, ["approver GET http://approve.wallet.test/overview?a=1 https"]);
});

test("waker: starts a server that is off, and only then", async (t) => {
  for (const [status, started, wallet] of [["TERMINATED", true, 530], ["TERMINATED", true, "down"], ["STOPPING", false, 530], ["STAGING", false, "down"], ["RUNNING", false, 502]]) {
    const run1 = await run(t, { wallet, status });
    assert.equal(run1.started, started, status);
    assert.equal(run1.reply.status, 503);
    assert.match(run1.text, /Waking the wallet/);
    t.mock.restoreAll();
  }
});

test("waker: says so when Google refuses, and answers scripts in JSON", async (t) => {
  const { reply, text } = await run(t, { wallet: 530, start: 403, headers: { "Cf-Access-Jwt-Assertion": "signed" } });
  assert.equal(reply.headers.get("content-type"), "application/json");
  assert.match(JSON.parse(text).message, /did not start/);
  t.mock.restoreAll();
  const refused = await run(t, { wallet: 530, exchange: 403 });
  assert.match(refused.text, /did not start/);
  assert.equal(refused.started, false);
});

test("waker: without Cloudflare Access it does nothing", async (t) => {
  const { reply, calls } = await run(t, { wallet: 530, headers: {} });
  assert.equal(reply.status, 403);
  assert.deepEqual(calls, []);
});
