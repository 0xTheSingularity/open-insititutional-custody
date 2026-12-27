# Separate signer machines on a live chain: what is missing

`oic-node` (`services/node-runner`) runs three signers, an authority, a
gateway and a witness as separate processes on separate hosts. It cannot move
funds on any chain, Singularity included. Nothing here is built yet.

## What works today

Provisioning, the transport between hosts, roster checks, the networked FROST
key ceremony, share refresh and repair, signer halt, readmission after a
restart, and the witness. `services/signer-net/tests/network.rs` signs a
Solana transfer across signer processes, against a simulator, from a test.

## What is missing

| # | Gap | Evidence | Work |
|---|-----|----------|------|
| 1 | No way to ask for a transfer. The gateway role bridges messages and takes content uploads; nothing creates an intent, collects approvals, runs the coordinator or broadcasts. | `main.rs::run` builds no coordinator; the crate depends on neither `oic-service-api` nor `oic-service-coordinator` | Run the API, coordinator, broadcaster and reconciler in the gateway, using the `signer-net` `Gateway` as the signer endpoints. The local stack already does this behind `OIC_SIGNER_NETWORK=commonware` with in-host nodes (`services/local-stack/src/commonware.rs`). |
| 2 | No chain. Nothing reads Singularity or broadcasts to it. | the crate has no `chain-rpc` dependency | Move the Singularity profile, broadcaster, block source and `solana-watch.json` handling (`local-stack/src/live.rs`) into a crate both binaries use. |
| 3 | Signers enroll no assets, wallets, vaults or destinations, and trust no approver. | `provision.rs` signs an empty material enrollment and `SignerTrustConfig::genesis` | Provision them from a signed file that the three owners review. |
| 4 | One machine generates every secret, and the administrator keys sit in the topology directory. | `provision.rs`, `admin-ceremony/` | Each host generates its own keys and exports public halves; a roster is signed by the owners on their own devices. |
| 5 | No single cut-over from the current wallet. The new key has a new address. | the ceremony always makes a new key | Move funds with an ordinary approved transfer. Do not copy shares out of the old installation. |
| 6 | A restarted signer needs `readmit` and a fleet restart. | `deploy/README.md`, "Recovery" | Acceptable for three people; put it in the runbook. |

## Order

1. Items 1 and 2 against a local `solana-test-validator`: one transfer and one
   deposit end to end with three signer processes.
2. Item 3, then a halted-signer and lost-share drill.
3. Item 4, then three real hosts.
4. External review of the ceremony (`signer-network.md`, "Networked key
   generation") before any real funds.

Items 1 to 4 change who can cause a signature. Review each as security work.
