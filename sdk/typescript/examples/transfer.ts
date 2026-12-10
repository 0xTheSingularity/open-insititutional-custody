/**
 * How to move one transfer end to end with the SDK: read the wallet,
 * create the transfer, wait for an approver, submit, and wait for finality.
 * The same code moves a native coin, an ERC-20 or an SPL token: the asset id
 * decides. Not audited; never use with real funds.
 *
 * Run against a local stack (docs/local-stack.md), approving from another
 * terminal with `bash scripts/local-stack/approve.sh "$INSTALL" example-1`:
 *
 *   OIC_URL=http://127.0.0.1:8787 OIC_TOKEN=$(jq -r .token "$INSTALL/handoff/console.json") \
 *   OIC_CATALOG="$INSTALL/handoff/catalog.json" node examples/transfer.ts
 *
 * Verify: `cd sdk/typescript && npm run typecheck`.
 */
import { readFileSync } from "node:fs";
import { OicApiError, OicClient, transferIntent } from "../src/index.ts";

const oic = new OicClient({ baseUrl: process.env.OIC_URL ?? "http://127.0.0.1:8787", token: process.env.OIC_TOKEN ?? "" });
const catalog = JSON.parse(readFileSync(process.env.OIC_CATALOG ?? "catalog.json", "utf8"));

const wallet = await oic.getWallet(catalog.wallets[0].chain_wallet_id);
console.log("balances", JSON.stringify((await oic.getBalances(wallet.chain_wallet_id)).balances));

const intentId = process.env.OIC_INTENT_ID ?? "example-1";
const record = await oic.createTransfer(
  transferIntent({
    intentId,
    institutionId: catalog.institution_id,
    environmentId: catalog.environment_id,
    wallet,
    assetId: catalog.assets[0].asset_id,
    amountBaseUnits: 1_000_000n,
    destinationId: catalog.destinations[0].destination_id,
    destinationVersion: catalog.destinations[0].version,
    maxNetworkFeeBaseUnits: 10n ** 16n,
    proposerCredentialId: catalog.proposer_credential_id,
    externalReference: `invoice-${intentId}`,
  }),
  intentId,
);
console.log("created", record.built.candidate.candidate_id, "screening/co-signer:", JSON.stringify(await oic.getChecks(intentId)));

for (;;) {
  try {
    const signed = await oic.submit(intentId);
    console.log("signed", signed.issuance?.signed.signed.chain_tx_id);
    console.log("final", await oic.waitForFinal(signed.built.candidate.operation_family_id, { timeoutMs: 600_000 }));
    break;
  } catch (e) {
    if (!(e instanceof OicApiError) || e.code !== "APPROVAL_REQUIRED") throw e;
    console.log("waiting for approval:", e.detail);
    await new Promise((r) => setTimeout(r, 3_000));
  }
}
