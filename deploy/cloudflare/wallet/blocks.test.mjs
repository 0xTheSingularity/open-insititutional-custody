import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { BlockRecord, FRESH_SLOTS } from "./blocks.js";

/** A Durable Object's storage.sql, on Node's own SQLite. */
function storage() {
  const db = new DatabaseSync(":memory:");
  return { exec: (query, ...values) => { const s = db.prepare(query); const rows = /^SELECT/.test(query) ? s.all(...values) : (s.run(...values), []); return { toArray: () => rows }; } };
}

/** A node like the real one: past 150 slots it invents linked, empty blocks. */
function node(tip) {
  const chain = { tip, broken: null, reads: 0 };
  const hash = (slot) => (slot < chain.tip - 150 ? `invented-${slot}` : `real-${slot}`);
  chain.rpc = async (method, [slot]) => {
    if (method === "getSlot") return chain.tip;
    chain.reads++;
    if (slot === chain.broken) return { blockhash: "x", previousBlockhash: "other", parentSlot: slot - 1, transactions: [] };
    return { blockhash: hash(slot), previousBlockhash: hash(slot - 1), parentSlot: slot - 1, transactions: slot < chain.tip - 150 ? [] : [{ slot }] };
  };
  return chain;
}

const catchUp = async (record) => { let n = 0, got; while ((got = await record.record())) n += got; return n; };

test("blocks: saved while fresh, served long after the node forgets", async () => {
  const chain = node(1000), record = new BlockRecord(storage(), chain.rpc);
  assert.equal(await catchUp(record), FRESH_SLOTS + 1);
  for (let i = 0; i < 80; i++) { chain.tip += 11; await catchUp(record); }
  const old = await record.block(1000);
  assert.equal(old.blockhash, "real-1000");
  assert.deepEqual(old.transactions, [{ slot: 1000 }]);
  assert.equal((await record.block(1000, { transactionDetails: "none" })).transactions, undefined);
});

test("blocks: an old block that was not saved is refused, a fresh one goes to the node", async () => {
  const chain = node(1000), record = new BlockRecord(storage(), chain.rpc);
  await assert.rejects(record.block(800), /was not recorded/);
  assert.equal(await record.block(999), null);
});

test("blocks: after a long stop the gap stays a gap", async () => {
  const chain = node(1000), record = new BlockRecord(storage(), chain.rpc);
  await catchUp(record);
  chain.tip = 2000;
  await catchUp(record);
  assert.equal((await record.block(1000)).blockhash, "real-1000");
  await assert.rejects(record.block(1500), /was not recorded/);
  assert.equal((await record.block(2000)).blockhash, "real-2000");
});

test("blocks: a block that does not follow, or a chain that went back, is never saved", async () => {
  const chain = node(1000), record = new BlockRecord(storage(), chain.rpc);
  await catchUp(record);
  chain.tip = 1005;
  chain.broken = 1003;
  await assert.rejects(record.record(), /does not follow/);
  assert.equal(record.last().slot, 1002);
  chain.tip = 900;
  await assert.rejects(record.record(), /went back/);
  assert.equal(record.last().slot, 1002);
});
