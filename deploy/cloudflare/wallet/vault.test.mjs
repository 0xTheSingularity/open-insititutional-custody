import assert from "node:assert/strict";
import { test } from "node:test";
import { Vault } from "./vault.js";

const text = (s) => new TextEncoder().encode(s);
function world() {
  const store = new Map(), objects = new Map(), copies = new Map();
  const bucket = (held) => ({
    get: async (k) => (held.has(k) ? { arrayBuffer: async () => held.get(k).slice().buffer } : null),
    put: async (k, v) => { if (w.failPut) throw new Error("R2 is down"); held.set(k, new Uint8Array(v)); },
    delete: async (k) => void held.delete(k),
  });
  const w = {
    objects, copies, store, failPut: false,
    storage: { get: async (k) => structuredClone(store.get(k)), put: async (k, v) => void store.set(k, structuredClone(v)), sync: async () => {} },
    buckets: [bucket(objects), bucket(copies)],
    // Stands for KMS: opens only for somebody on the team.
    kms: {
      wrap: async (raw) => Buffer.from(raw).toString("hex"),
      unwrap: async (s, signIn) => { if (signIn !== "team") throw new Error("KMS refused"); return new Uint8Array(Buffer.from(s, "hex")); },
    },
  };
  w.vault = () => new Vault(w);
  return w;
}

test("vault: wakes with the newest state, and what is stored is not readable", async () => {
  const w = world(), first = w.vault();
  assert.equal(await first.open("team"), null);
  for (const s of ["one", "two", "three"]) await first.save(async () => text(s));
  assert.equal(new TextDecoder().decode(await w.vault().open("team")), "three");
  assert.ok([...w.objects.values()].every((o) => !Buffer.from(o).includes("three")));
  await assert.rejects(w.vault().open("stranger"), /KMS refused/);
});

test("vault: a missing, damaged or swapped newest copy is read from the other bucket; without one it is refused, never replaced by an older one", async (t) => {
  t.mock.method(console, "error", () => {});
  for (const [harm, error] of [
    [(o, newest) => o.delete(newest), /missing/],
    [(o, newest) => { o.get(newest)[20] ^= 1; }, /damaged/],
    [(o, newest, older) => o.set(newest, o.get(older)), /damaged/],
  ]) {
    const w = world(), v = w.vault();
    await v.open("team");
    await v.save(async () => text("older"));
    await v.save(async () => text("newest"));
    const [older, newest] = [...w.objects.keys()].sort();
    harm(w.objects, newest, older);
    const woken = w.vault();
    assert.equal(new TextDecoder().decode(await woken.open("team")), "newest");
    harm(w.copies, newest, older);
    await assert.rejects(w.vault().open("team"), error);
    await woken.save(async () => text("mended"));
    assert.equal(new TextDecoder().decode(await w.vault().open("team")), "mended");
  }
});

test("vault: a failed save says so, keeps the last good copy, and the next one works", async () => {
  const w = world(), v = w.vault();
  await v.open("team");
  await v.save(async () => text("good"));
  w.failPut = true;
  await assert.rejects(v.save(async () => text("lost")), /R2 is down/);
  w.failPut = false;
  assert.equal(new TextDecoder().decode(await w.vault().open("team")), "good");
  await v.save(async () => text("later"));
  assert.equal(new TextDecoder().decode(await w.vault().open("team")), "later");
});

test("vault: saves asked for together each read the state in turn; a locked vault saves nothing", async () => {
  const w = world(), v = w.vault();
  await assert.rejects(v.save(async () => text("x")), /locked/);
  await v.open("team");
  let state = 0, reading = 0;
  await Promise.all(Array.from({ length: 25 }, () => v.save(async () => { assert.equal(++reading, 1); await null; reading--; return text(String(++state)); })));
  assert.equal(new TextDecoder().decode(await w.vault().open("team")), "25");
  assert.deepEqual([w.objects.size, w.copies.size], [20, 20]);
});
