# How to call the custody API from TypeScript (`@oic/sdk`)

> Not audited; never use with real funds. Mainnet stays refused by the
> server unless `mainnet_enabled` is on; the SDK cannot change that.

`OicClient` covers the routes of `services/api` (see
`services/api/openapi.json`) that an integrator needs. It holds a bearer
token, never a key, and never signs: approvers sign grants with their own
client (`oic-approve`, passkeys) and the custody stack signs a transaction
only after policy, screening, any co-signer and the approval quorum pass.

| Area | Methods |
|---|---|
| Vaults and addresses | `createVault`, `getWallet`, `enrollWallet` |
| Balances | `getBalances` |
| Transfers (native, ERC-20, SPL, and every other adapter) | `transferIntent`, `createTransfer`, `getTransfer`, `getPreview`, `submit`, `cancel`, `getOperation`, `refresh`, `waitForFinal` |
| Approvals and pre-sign checks | `approve`, `getChecks`, `rescreen` |
| Webhooks and audit | `subscribeWebhook`, `getWebhook`, `events`, `exportAudit` |

```ts
import { OicClient, OicApiError, transferIntent } from "@oic/sdk";

const oic = new OicClient({ baseUrl: "http://127.0.0.1:8787", token: process.env.OIC_TOKEN! });
const wallet = await oic.getWallet("wallet-evm");
const record = await oic.createTransfer(transferIntent({
  intentId: "invoice-42", institutionId: "local-institution", environmentId: "dev", wallet,
  assetId: "native-evm", amountBaseUnits: 1_500_000n, destinationId: "beneficiary-evm",
  destinationVersion: 1, maxNetworkFeeBaseUnits: 10n ** 16n,
  proposerCredentialId: "local-proposer", externalReference: "invoice-42",
}), "invoice-42");
// An ERC-20 or SPL transfer is the same call with that token's asset id,
// once the token and a destination for it are enrolled.
// An approver signs the preview with its own client, then posts the grant:
// await approverClient.approve("invoice-42", grant);
const signed = await oic.submit("invoice-42");
await oic.waitForFinal(signed.built.candidate.operation_family_id);
```

Amounts are base units: pass a `bigint` or a decimal string, never a JS
number. A refusal throws `OicApiError` with the server's `code`, such as
`APPROVAL_REQUIRED` (quorum or co-signer missing) or `POLICY_DENIED`
(screening refused, co-signer rejected, limits). `examples/transfer.ts`
runs the whole loop against a local stack.

## Tests

`test/client.test.ts` checks routes and amounts without a server.
`test/local-stack.test.ts` bootstraps a real `oic-local-stack`, signs the
grant with the real `oic-approve` CLI, and moves native EVM and Solana
transfers to `FINALIZED_SUCCESS`, then reads events, a webhook subscription
and the audit export.

Verify: `cargo build --locked -p oic-service-local-stack -p oic-approval-client && cd sdk/typescript && npm ci && npm run typecheck && npm test`
