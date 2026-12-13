/**
 * How the client maps calls to routes without a server: each method sends
 * the right method, path, bearer and idempotency key, transfer intents keep
 * native, ERC-20 and SPL amounts exact, and refusals become `OicApiError`.
 * Not audited; never use with real funds.
 *
 * Verify: `cd sdk/typescript && npm test`.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { OicApiError, OicClient, transferIntent } from "../src/index.ts";

function recorder(status = 200, body: unknown = {}) {
  const calls: Array<{ url: string; init: RequestInit }> = [];
  const fetchImpl = (async (url: string, init: RequestInit) => {
    calls.push({ url, init });
    return new Response(typeof body === "string" ? body : JSON.stringify(body), { status });
  }) as unknown as typeof fetch;
  return { calls, client: new OicClient({ baseUrl: "https://api.test/", token: "t0k", fetch: fetchImpl }) };
}

test("transfer intents keep exact base units for native, ERC-20 and SPL assets", () => {
  const wallet = { vault_id: "ops", chain_wallet_id: "w", chain_profile_id: "p" };
  for (const [assetId, amount] of [["native-eth", 10n ** 18n + 1n], ["usdc-erc20", 1_234_567n], ["usdc-spl", 340282366920938463463374607431768211455n]] as const) {
    const i = transferIntent({ intentId: `i-${assetId}`, institutionId: "inst", environmentId: "testnet", wallet, assetId, amountBaseUnits: amount, destinationId: "d", destinationVersion: 2, maxNetworkFeeBaseUnits: 5n, proposerCredentialId: "p", externalReference: "r", createdAt: 7 });
    assert.equal(i.operation.asset_transfer.amount_base_units, amount.toString());
    assert.equal(i.operation.asset_transfer.asset_id, assetId);
    assert.equal(i.constraints.approval_mode, "exact_candidate");
    assert.equal(i.created_at, 7);
  }
});

test("methods hit their documented routes with bearer and idempotency key", async () => {
  const { calls, client } = recorder();
  await client.createTransfer({} as never, "idem-1");
  await client.approve("a/b", {} as never);
  await client.submit("x");
  await client.getChecks("x");
  await client.rescreen("x");
  await client.getBalances("w");
  await client.subscribeWebhook({ subscription_id: "s", url: "https://h.example/", kinds: [] });
  await client.events(5, 10);
  await client.exportAudit();
  const seen = calls.map((c) => `${c.init.method} ${c.url}`);
  assert.deepEqual(seen, [
    "POST https://api.test/v1/intents",
    "POST https://api.test/v1/intents/a%2Fb/approvals",
    "POST https://api.test/v1/intents/x/submit",
    "GET https://api.test/v1/intents/x/checks",
    "POST https://api.test/v1/intents/x/screening",
    "GET https://api.test/v1/wallets/w/balances",
    "POST https://api.test/v1/webhooks",
    "GET https://api.test/v1/events?after=5&limit=10",
    "GET https://api.test/v1/export",
  ]);
  const headers = calls[0].init.headers as Record<string, string>;
  assert.equal(headers.authorization, "Bearer t0k");
  assert.equal(headers["idempotency-key"], "idem-1");
  assert.equal((calls[2].init.headers as Record<string, string>)["idempotency-key"], undefined);
});

test("a refusal becomes OicApiError with the server's code", async () => {
  const { client } = recorder(409, { code: "POLICY_DENIED", detail: "screening refused the destination" });
  await assert.rejects(client.submit("x"), (e: unknown) => e instanceof OicApiError && e.status === 409 && e.code === "POLICY_DENIED" && e.detail.includes("screening"));
  const gateway = recorder(502, "Bad Gateway").client;
  await assert.rejects(gateway.submit("x"), (e: unknown) => e instanceof OicApiError && e.status === 502 && e.code === "HTTP_ERROR" && e.detail === "Bad Gateway");
});

test("plain-http remote origins, dot-only ids and stalled polls are refused", async () => {
  for (const baseUrl of ["http://custody.example", "http://localhost:pw@custody.example/"]) {
    assert.throws(() => new OicClient({ baseUrl, token: "t" }), TypeError, baseUrl);
  }
  assert.ok(new OicClient({ baseUrl: "http://127.0.0.1:8787", token: "t" }));
  assert.throws(() => recorder().client.getTransfer(".."), TypeError);
  const stalled = (async (_url: string, init: RequestInit) =>
    new Promise((_, reject) => init.signal?.addEventListener("abort", () => reject(init.signal?.reason)))) as unknown as typeof fetch;
  const client = new OicClient({ baseUrl: "https://api.test", token: "t", fetch: stalled });
  const started = Date.now();
  await assert.rejects(client.waitForFinal("family-1", { timeoutMs: 200 }));
  assert.ok(Date.now() - started < 2_000, "the deadline aborts the pending refresh");
});

test("signer trust, admin roster and configuration proposal methods hit their documented routes", async () => {
  const { calls, client } = recorder();
  const config = { config_epoch: 2, administrative_signatures: [] } as never;
  await client.getSignerTrust();
  await client.listSignerTrustProposals();
  await client.proposeSignerTrust(config);
  await client.getConfigurationProposal("cfg-1");
  await client.approveConfigurationProposal("cfg-1", { credential_id: "admin-1", signature: { scheme: "ed25519_pure", bytes: "0x00" } });
  await client.activateConfigurationProposal("cfg/1");
  await client.getAdminRoster();
  await client.listAdminRosterProposals();
  await client.proposeAdminRoster({ roster_epoch: 2, administrative_signatures: [] } as never);
  await client.proposeEnrollmentResign(3);
  await client.proposeSignerTrustResign(3);
  await client.proposePolicyResign(3);
  await client.proposeDestinationResign("dest-1", 3);
  await client.proposeDestinationResign("dest-1", 3, 1);
  assert.deepEqual(calls.map((c) => `${c.init.method} ${c.url}`), [
    "GET https://api.test/v1/signer-trust",
    "GET https://api.test/v1/signer-trust/proposals",
    "POST https://api.test/v1/signer-trust/proposals",
    "GET https://api.test/v1/configuration-proposals/cfg-1",
    "POST https://api.test/v1/configuration-proposals/cfg-1/approvals",
    "POST https://api.test/v1/configuration-proposals/cfg%2F1/activate",
    "GET https://api.test/v1/admin-roster",
    "GET https://api.test/v1/admin-roster/proposals",
    "POST https://api.test/v1/admin-roster/proposals",
    "POST https://api.test/v1/material-enrollment/proposals",
    "POST https://api.test/v1/signer-trust/resign",
    "POST https://api.test/v1/policies/resign",
    "POST https://api.test/v1/destinations/resign",
    "POST https://api.test/v1/destinations/resign",
  ]);
  assert.deepEqual(JSON.parse(calls[8].init.body as string), { roster_epoch: 2, administrative_signatures: [] });
  assert.deepEqual(JSON.parse(calls[9].init.body as string), { min_signatures: 3 });
  assert.deepEqual(JSON.parse(calls[10].init.body as string), { min_signatures: 3 });
  assert.deepEqual(JSON.parse(calls[11].init.body as string), { min_signatures: 3 });
  assert.deepEqual(JSON.parse(calls[12].init.body as string), { destination_id: "dest-1", min_signatures: 3 });
  assert.deepEqual(JSON.parse(calls[13].init.body as string), { destination_id: "dest-1", min_signatures: 3, version: 1 });
  assert.deepEqual(JSON.parse(calls[2].init.body as string), { config_epoch: 2, administrative_signatures: [] });
  assert.equal(JSON.parse(calls[4].init.body as string).credential_id, "admin-1");
});
