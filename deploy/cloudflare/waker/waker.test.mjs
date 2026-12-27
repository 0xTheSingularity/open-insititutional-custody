import assert from "node:assert/strict";
import { generateKeyPairSync, createVerify } from "node:crypto";
import { test } from "node:test";
import waker from "./waker.js";

const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048, privateKeyEncoding: { type: "pkcs8", format: "pem" }, publicKeyEncoding: { type: "spki", format: "pem" } });
const env = {
  GCP_INSTANCE: "projects/p/zones/z/instances/i",
  GCP_KEY: JSON.stringify({ client_email: "waker@p.test", private_key: privateKey, token_uri: "https://token.test/" }),
};
const navigate = { "Cf-Access-Jwt-Assertion": "signed", "Sec-Fetch-Mode": "navigate" };

/** Runs one request with a fake wallet, Google sign-in and server. */
async function run(t, { wallet, status = "TERMINATED", start = 200, headers = navigate }) {
  const calls = [];
  t.mock.method(console, "error", () => {});
  t.mock.method(globalThis, "fetch", async (input, init = {}) => {
    const url = typeof input === "string" ? input : input.url;
    calls.push(`${init.method ?? "GET"} ${url}`);
    if (url === "https://token.test/") {
      const [head, body, signature] = init.body.get("assertion").split(".");
      assert.ok(createVerify("RSA-SHA256").update(`${head}.${body}`).verify(publicKey, signature, "base64url"));
      return Response.json({ access_token: "token" });
    }
    if (url.endsWith("/start")) return new Response("{}", { status: start });
    if (url.startsWith("https://compute.googleapis.com/")) return Response.json({ status });
    return new Response("wallet", { status: wallet });
  });
  const reply = await waker.fetch(new Request("https://wallet.test/overview", { headers }), env);
  return { reply, text: await reply.text(), started: calls.some((c) => c.startsWith("POST https://compute")), calls };
}

test("waker: a running wallet is passed through untouched", async (t) => {
  for (const wallet of [200, 404, 500, 503]) {
    const { reply, text, calls } = await run(t, { wallet });
    assert.equal(reply.status, wallet);
    assert.equal(text, "wallet");
    assert.equal(calls.length, 1);
    t.mock.restoreAll();
  }
});

test("waker: starts a server that is off, and only then", async (t) => {
  for (const [status, started] of [["TERMINATED", true], ["STOPPING", false], ["STAGING", false], ["RUNNING", false]]) {
    const run1 = await run(t, { wallet: 530, status });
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
});

test("waker: without Cloudflare Access it does nothing", async (t) => {
  const { reply, calls } = await run(t, { wallet: 530, headers: {} });
  assert.equal(reply.status, 403);
  assert.deepEqual(calls, []);
});
