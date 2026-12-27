import assert from "node:assert/strict";
import test from "node:test";
import { CustodyRequestError, wasRefused } from "../src/lib/custody-client";

test("only a clear 4xx counts as refused; anything else has an unknown outcome", () => {
  const failed = (status: number | null) => wasRefused(new CustodyRequestError("x", status, true));
  assert.equal(failed(422), true);
  assert.equal(failed(403), true);
  for (const status of [null, 200, 500, 502, 503]) assert.equal(failed(status), false);
  assert.equal(wasRefused(new Error("x")), false);
});
