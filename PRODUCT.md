# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

- **Treasury operators** propose transfers from a vault and follow them to reconciliation.
- **Business approvers** approve one exact operation, outside the console, in the approver client or `oic-approve`.
- **Security administrators** run the workspace: people, roles, per-vault access, policy and governance proposals at an administrative quorum.
- **Domain operators and auditors** read operations, cases, activity and exports.
- **Evaluators** install OIC on a fresh machine to see a test transfer settle end to end.

Role names and capabilities are defined in `apps/console/src/lib/roles.ts`.

## Product Purpose

Open Institutional Custody (OIC) is self-hosted, threshold-signed custody for an institution's treasury. Success means a person on a fresh machine can start the stack in one or two clicks, fund a testnet vault, propose a transfer, approve it in a separate approver client, and watch it sign, broadcast and reconcile with a signed checkpoint.

## Positioning

The console never holds approval authority. Approvals are recomputed from the package bytes and signed in a separate client, signers release only for an approved candidate, and every outcome is reconciled against the chain and the journal before it is shown as current.

## Operating Context

- Install: `install.sh` and `oic demo`; the persistent stack under `scripts/local-stack/`; the console on `127.0.0.1:4174`; the stack on `127.0.0.1:8787`.
- Networks: local simulators, and public testnets Sepolia, Solana devnet and Bitcoin signet. Mainnet is locked by `services/local-stack/config/mainnet-gate.json` until a specialist review signs off.
- Approval: the browser approver on its own origin, and the `oic-approve` CLI.

## Capabilities and Constraints

- Not audited. Every custody screen says "Not audited; never use with real funds." (`AUDIT_NOTICE` in `apps/console/src/components/custody-notice.tsx`).
- Every screen that shows balances, addresses or a transfer names its network with `NetworkBadge`.
- Hiding a control is never enforcement; the server checks every capability. A disabled control says why.
- Different networks are never summed. Settled, reserved and available amounts stay separate.
- Open decisions: token registry and asset proposals, signed audit export, vault policy tiers in the console.

## Brand Commitments

- Console brand name: "The Singularity", with the mark at `apps/console/public/brand/mark.svg`.
- Copy is plain and specific. It names the network, the state and the next step, and never implies production readiness.

## Evidence on Hand

- `oic demo` settles one EVM and one Solana transfer and verifies the signed audit export.
- No customers, audits or production deployments exist. Never claim them.

## Product Principles

1. Safety is visible: the audit notice, the network badge and the reason for every disabled action are always on screen.
2. Approval stays outside the console.
3. Show only reconciled truth as current; stale evidence is labelled stale.
4. One or two clicks from a fresh machine to a working testnet stack.

## Accessibility & Inclusion

WCAG 2.2 AA: 4.5:1 body contrast, visible focus, keyboard-reachable actions, and tables that scroll in a labelled region on narrow screens.
