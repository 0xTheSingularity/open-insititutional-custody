/**
 * How the SDK drives a real development custody stack: bootstrap
 * `oic-local-stack`, start it on a free port, and move native EVM and Solana
 * transfers through `OicClient` (wallets, balances, transfer, preview,
 * approval signed by the real `oic-approve` CLI, checks, submit, finality),
 * then webhooks, events and audit export. Not audited; never use with real funds.
 *
 * Needs the debug binaries: `cargo build --locked -p oic-service-local-stack -p oic-approval-client`.
 * Set `OIC_BIN_DIR` to use another directory than `../../target/debug`.
 *
 * Verify: `cd sdk/typescript && npm test`.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { OicApiError, OicClient, transferIntent, type ChainWallet } from "../src/index.ts";

const bin = resolve(process.env.OIC_BIN_DIR ?? join(import.meta.dirname, "../../../target/debug"));
const stack = join(bin, "oic-local-stack");
const approveCli = join(bin, "oic-approve");
const PASSPHRASE = "sdk-local-stack-test-passphrase";

interface Stack {
  dir: string;
  child: ChildProcess;
  url: string;
  token: (name: string) => string;
}

async function startStack(): Promise<Stack> {
  assert.ok(existsSync(stack) && existsSync(approveCli), `build the binaries first: cargo build --locked -p oic-service-local-stack -p oic-approval-client (looked in ${bin})`);
  const dir = mkdtempSync(join(tmpdir(), "oic-sdk-"));
  let child: ChildProcess | undefined;
  try {
    const env = { ...process.env, OIC_SDK_PASS: PASSPHRASE };
    execFileSync(approveCli, ["keygen", "--out", join(dir, "approver.json"), "--credential-id", "independent-approver", "--role", "treasury_approver", "--passphrase-env", "OIC_SDK_PASS"], { env });
    const publicKey = JSON.parse(readFileSync(join(dir, "approver.json"), "utf8")).public_key_hex as string;
    execFileSync(stack, ["bootstrap", "--state", join(dir, "state"), "--handoff", join(dir, "handoff"), "--approver-public-key", publicKey]);
    const ready = join(dir, "ready.json");
    const started = spawn(stack, ["start", "--state", join(dir, "state"), "--listen", "127.0.0.1:0", "--ready-file", ready], { stdio: "ignore" });
    child = started;
    const deadline = Date.now() + 60_000;
    let address = "";
    while (!address) {
      assert.ok(started.exitCode === null, "oic-local-stack exited during startup");
      assert.ok(Date.now() < deadline, "oic-local-stack did not become ready");
      try {
        address = JSON.parse(readFileSync(ready, "utf8")).address;
      } catch {
        await new Promise((r) => setTimeout(r, 50));
      }
    }
    const token = (name: string) => JSON.parse(readFileSync(join(dir, "handoff", `${name}.json`), "utf8")).token as string;
    return { dir, child: started, url: `http://${address}`, token };
  } catch (e) {
    // The caller's cleanup only runs after a successful start.
    child?.kill();
    rmSync(dir, { recursive: true, force: true });
    throw e;
  }
}

/** The simulator controls are a local development extension, not part of the SDK. */
async function control(s: Stack, body: Record<string, unknown>): Promise<void> {
  const r = await fetch(`${s.url}/local/v1/controls`, {
    method: "POST",
    headers: { authorization: `Bearer ${s.token("operator")}`, "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  assert.equal(r.status, 200, await r.text());
}

test("sdk moves native EVM and Solana transfers through a local stack", { timeout: 300_000 }, async () => {
  const s = await startStack();
  try {
    const console_ = new OicClient({ baseUrl: s.url, token: s.token("console") });
    const approver = new OicClient({ baseUrl: s.url, token: s.token("approval") });
    const auditor = new OicClient({ baseUrl: s.url, token: s.token("auditor") });
    const reader = new OicClient({ baseUrl: s.url, token: s.token("reader") });
    const catalog = JSON.parse(readFileSync(join(s.dir, "handoff", "catalog.json"), "utf8"));

    // A reader cannot propose; refusals carry the server's code and status.
    await assert.rejects(
      reader.createTransfer({} as never, "x"),
      (e: unknown) => e instanceof OicApiError && e.status === 403,
    );

    for (const [i, chain] of ["evm", "solana"].entries()) {
      const walletId = catalog.wallets[i].chain_wallet_id as string;
      const wallet: ChainWallet = await reader.getWallet(walletId);
      assert.equal(wallet.chain_wallet_id, walletId);
      assert.equal(wallet.vault_id, "operating");

      await control(s, { chain, id: `receive-${chain}`, action: "receive", amount: "10000000" });
      await control(s, { chain, id: `fees-${chain}`, action: "fund_fees", amount: chain === "evm" ? "100000000000000000" : "100000000" });
      await control(s, { chain, id: `fund-final-${chain}`, action: "advance", blocks: 4 });
      if (chain === "solana") await control(s, { chain, id: `fund-final-next-${chain}`, action: "advance", blocks: 4 });
      const balances = await reader.getBalances(walletId);
      assert.ok(balances.balances.some((b) => b.asset_id === catalog.assets[i].asset_id), JSON.stringify(balances));

      const intentId = `sdk-${chain}`;
      const intent = transferIntent({
        intentId,
        institutionId: catalog.institution_id,
        environmentId: catalog.environment_id,
        wallet,
        assetId: catalog.assets[i].asset_id,
        amountBaseUnits: 1_234_567n,
        destinationId: catalog.destinations[i].destination_id,
        destinationVersion: catalog.destinations[i].version,
        maxNetworkFeeBaseUnits: chain === "evm" ? 10n ** 16n : 20_000n,
        proposerCredentialId: catalog.proposer_credential_id,
        externalReference: `sdk-test-${chain}`,
      });
      const created = await console_.createTransfer(intent, `sdk-${chain}-key`);
      assert.deepEqual(await console_.createTransfer(intent, `sdk-${chain}-key`), created, "same key returns the same candidate");
      await assert.rejects(console_.submit(intentId), (e: unknown) => e instanceof OicApiError && e.code === "APPROVAL_REQUIRED");
      assert.deepEqual(await console_.getChecks(intentId), [], "the local vault is not screened");

      // The approver reviews the preview and signs with its own key and client.
      const preview = await approver.getPreview(intentId);
      const pkg = join(s.dir, `${intentId}.package.json`);
      const out = join(s.dir, `${intentId}.grant.json`);
      writeFileSync(pkg, JSON.stringify(preview));
      execFileSync(approveCli, ["approve", "--trust", join(s.dir, "handoff", "trust.json"), "--package", pkg, "--key", join(s.dir, "approver.json"), "--passphrase-env", "OIC_SDK_PASS", "--grant-id", `grant-${intentId}`, "--ttl-seconds", "300", "--out", out, "--yes"], { env: { ...process.env, OIC_SDK_PASS: PASSPHRASE }, stdio: "ignore" });
      const approved = await approver.approve(intentId, JSON.parse(readFileSync(out, "utf8")));
      assert.equal(approved.approvals.length, 1);

      const signed = await console_.submit(intentId);
      assert.equal(signed.dispatch, "signed");
      assert.ok(signed.issuance?.signed.signed.chain_tx_id);
      const family = signed.built.candidate.operation_family_id;
      await control(s, { chain, id: `pay-final-${chain}`, action: "advance", blocks: 4 });
      if (chain === "solana") await control(s, { chain, id: `pay-final-next-${chain}`, action: "advance", blocks: 4 });
      assert.equal(await console_.waitForFinal(family, { timeoutMs: 30_000 }), "FINALIZED_SUCCESS");
      assert.equal((await reader.getOperation(family)).lifecycle, "FINALIZED_SUCCESS");
    }

    const subscription = await auditor.subscribeWebhook({ subscription_id: "sdk-hook", url: "http://127.0.0.1:9/hook", kinds: ["operation_state_changed"] });
    assert.equal(subscription.active, true);
    assert.equal((await auditor.getWebhook("sdk-hook")).subscription_id, "sdk-hook");
    await assert.rejects(console_.subscribeWebhook({ subscription_id: "x", url: "https://a.example/", kinds: [] }), (e: unknown) => e instanceof OicApiError && e.status === 403);

    const events = await auditor.events(0, 500);
    assert.ok(events.length > 0 && events.every((e, j) => j === 0 || e.body.sequence > events[j - 1].body.sequence));
    const exported = await auditor.exportAudit();
    assert.equal(exported.schema_version, 1);
    assert.ok(exported.authority && exported.operations);
  } finally {
    s.child.kill("SIGTERM");
    rmSync(s.dir, { recursive: true, force: true });
  }
});
