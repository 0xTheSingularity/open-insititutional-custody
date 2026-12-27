import assert from "node:assert/strict";
import { test } from "node:test";
import { leave, onlyReads } from "./gate.js";

const routes = { "sing.gate": { url: "https://rpc.sing.test", recorded: true }, "btc.gate": { url: "https://btc.test/api" } };
const rpc = (method, params = []) => JSON.stringify({ jsonrpc: "2.0", id: 7, method, params });

/** Sends one request out and returns the order in which things happened. */
async function run(t, url, body, { saveFails = false, blocks } = {}) {
  t.mock.method(console, "error", () => {});
  const order = [];
  const reply = await leave(new Request(url, body === undefined ? {} : { method: "POST", body, headers: { "Content-Type": "application/json", Authorization: "secret" } }), {
    route: routes[new URL(url).hostname], blocks: blocks ?? { block: async () => null },
    save: async () => { await null; if (saveFails) throw new Error("no"); order.push("saved"); },
    send: async (target, init) => { order.push(`sent ${target}`); assert.equal(init.headers.get("Authorization"), null); return Response.json({ result: "ok" }); },
  });
  return { order, reply };
}

test("gate: a payment leaves only after the state is saved", async (t) => {
  for (const [url, body, target] of [
    ["http://sing.gate/", rpc("sendTransaction"), "https://rpc.sing.test/"],
    ["http://sing.gate/", rpc("someNewMethod"), "https://rpc.sing.test/"],
    ["http://sing.gate/", `[${rpc("getSlot")},${rpc("sendTransaction")}]`, "https://rpc.sing.test/"],
    ["http://btc.gate/tx", "0200beef", "https://btc.test/api/tx"],
  ]) {
    assert.deepEqual((await run(t, url, body)).order, ["saved", `sent ${target}`]);
    t.mock.restoreAll();
    const held = await run(t, url, body, { saveFails: true });
    assert.deepEqual(held.order, []);
    assert.equal(held.reply.status, 503);
    t.mock.restoreAll();
  }
});

test("gate: reads go straight out, other addresses never do", async (t) => {
  assert.deepEqual((await run(t, "http://sing.gate/", rpc("getBalance"))).order, ["sent https://rpc.sing.test/"]);
  assert.deepEqual((await run(t, "http://btc.gate/address/x?a=1")).order, ["sent https://btc.test/api/address/x?a=1"]);
  const other = await run(t, "http://evil.test/", rpc("getBalance"));
  assert.deepEqual([other.reply.status, other.order], [403, []]);
  for (const body of ["", "[]", "null", "{}"]) assert.equal(onlyReads("POST", body), false);
});

test("gate: old blocks come from the record, and an unrecorded one is refused", async (t) => {
  const blocks = { block: async (slot, options) => { if (slot === 1) throw new Error("block 1 was not recorded"); return slot === 2 ? { blockhash: "real", details: options.transactionDetails } : null; } };
  const saved = await run(t, "http://sing.gate/", rpc("getBlock", [2, { transactionDetails: "none" }]), { blocks });
  assert.deepEqual([await saved.reply.json(), saved.order], [{ jsonrpc: "2.0", id: 7, result: { blockhash: "real", details: "none" } }, []]);
  const refused = await run(t, "http://sing.gate/", rpc("getBlock", [1]), { blocks });
  assert.match((await refused.reply.json()).error.message, /not recorded/);
  assert.deepEqual(refused.order, []);
  assert.deepEqual((await run(t, "http://sing.gate/", rpc("getBlock", [3]), { blocks })).order, ["sent https://rpc.sing.test/"]);
});

test("a read-only address refuses anything but GET", async () => {
  const sent = [];
  const go = (method) => leave(new Request("https://team.example/cdn-cgi/access/certs", { method, body: method === "GET" ? undefined : "{}" }), {
    route: { url: "https://team.example", readOnly: true },
    save: () => assert.fail("nothing to save"),
    blocks: {},
    send: async (url) => { sent.push(url); return new Response("keys"); },
  });
  assert.equal((await go("GET")).status, 200);
  assert.equal((await go("POST")).status, 403);
  assert.deepEqual(sent, ["https://team.example/cdn-cgi/access/certs"]);
});

test("a slow read is given up, a slow payment is not", async () => {
  const go = (method) => leave(new Request("http://sepolia.gate/", { method: "POST", body: JSON.stringify({ method }) }), {
    route: { url: "https://node.example" }, save: async () => {}, blocks: {}, readMs: 20,
    send: (_url, { signal }) => new Promise((done, fail) => {
      signal?.addEventListener("abort", () => fail(signal.reason));
      setTimeout(() => done(new Response("late")), 60);
    }),
  });
  assert.equal((await go("eth_call")).status, 504);
  assert.equal(await (await go("eth_sendRawTransaction")).text(), "late");
});
