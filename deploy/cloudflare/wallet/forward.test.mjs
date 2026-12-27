import assert from "node:assert/strict";
import http from "node:http";
import { test } from "node:test";
import { forward } from "./forward.mjs";

const listen = (server) => new Promise((done) => server.listen(0, "127.0.0.1", () => done(server.address().port)));

test("a request keeps its path and body and gets the front door's host name", async (t) => {
  const door = http.createServer(async (request, reply) => {
    const body = (await request.toArray()).join("");
    reply.writeHead(201).end([request.headers.host, request.method, request.url, body].join(" "));
  });
  const way = forward("localhost", await listen(door));
  const port = await listen(way);
  t.after(() => { door.close(); way.close(); });
  const reply = await fetch(`http://127.0.0.1:${port}/tx?a=1`, { method: "POST", body: "signed" });
  assert.equal(reply.status, 201);
  assert.equal(await reply.text(), "localhost POST /tx?a=1 signed");
});

test("a closed front door cuts the request instead of answering it", async (t) => {
  const gone = http.createServer();
  const port = await listen(gone);
  await new Promise((done) => gone.close(done));
  const way = forward("localhost", port);
  const mine = await listen(way);
  t.after(() => way.close());
  await assert.rejects(fetch(`http://127.0.0.1:${mine}/`));
});
