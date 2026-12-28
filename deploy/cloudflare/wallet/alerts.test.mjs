import assert from "node:assert/strict";
import { test } from "node:test";
import { email, Incidents, slack } from "./alerts.js";

const storage = () => { const m = new Map(); return { get: async (k) => m.get(k), put: async (k, v) => void m.set(k, v), delete: async (k) => m.delete(k) }; };

test("alerts: one message when a problem lasts, one when it ends", async () => {
  const said = [], incidents = new Incidents(storage(), async (text) => void said.push(text));
  const check = (problem) => incidents.check("chain", problem, { after: 3, over: "back" });
  for (const problem of ["down", null, "down", "down"]) await check(problem);
  assert.deepEqual(said, [], "short trouble is not news");
  for (const problem of ["down", "down", "down", null, null]) await check(problem);
  assert.deepEqual(said, ["down", "back"]);
});

test("alerts: a message Slack did not take is tried again", async (t) => {
  t.mock.method(console, "error", () => {});
  let up = false;
  const said = [], incidents = new Incidents(storage(), async (text) => { if (!up) throw new Error("no"); said.push(text); });
  const check = (problem) => incidents.check("wallet", problem, { over: "back" });
  await check("stopped");
  up = true;
  await check("stopped");
  await check("stopped");
  up = false;
  await check(null);
  up = true;
  await check(null);
  await check(null);
  assert.deepEqual(said, ["stopped", "back"]);
});

test("alerts: Slack gets only the text, email goes to company addresses only", async () => {
  const sent = [];
  await slack("https://hooks.slack.test/x", "hi", async (url, init) => { sent.push([url, init.body]); return new Response("ok"); });
  assert.deepEqual(sent, [["https://hooks.slack.test/x", '{"text":"hi"}']]);
  await assert.rejects(slack("https://hooks.slack.test/x", "hi", async () => new Response("", { status: 404 })), /404/);
  const mail = [], binding = { send: async (m) => void mail.push(m) }, settings = { from: "wallet@eto.test", domain: "eto.test" };
  await email(binding, settings, { to: ["a@eto.test"], subject: "s", text: "t" });
  assert.deepEqual(mail, [{ from: "wallet@eto.test", to: ["a@eto.test"], subject: "s", text: "t" }]);
  for (const to of [[], ["a@evil.test"], ["a@eto.test", "b@noteto.test"], ["a@evil.test,b@eto.test"], "a@eto.test"]) await assert.rejects(email(binding, settings, { to, subject: "s", text: "t" }), /company addresses/);
  assert.equal(mail.length, 1);
});
