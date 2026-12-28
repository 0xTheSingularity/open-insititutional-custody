# Development-only local custody stack

This Linux recipe runs actual D1 authorization, independent verification,
signing, broadcast and reconciliation libraries against the EVM, Solana,
Bitcoin and XRPL simulators. It cannot move real funds. It is not a production installation,
RFC003 D2 deployment, institutional SSO, or the whole RFC004 product.
The separate D2 development check below exercises live replicated approvals.

EVM uses **cggmp24 2-of-3 threshold ECDSA** (not audited; never use with real
funds; bootstrap generates each participant's Paillier primes, about a minute).
Bitcoin (P2WPKH, regtest `bcrt1` addresses) uses a development **1-of-1
secp256k1** key. Solana and XRPL use actual **2-of-3 FROST Ed25519**. All
shares and the D1 authority run under one local OS account. An install
bootstrapped with the earlier 1-of-1 EVM key refuses to open; bootstrap a new
one.
The profile's institution is `local-institution`, environment is `dev`, vault
is `operating`, proposer is `local-proposer`, and independent approver is
`independent-approver`. No production roots should be reused here.

## Start everything with one command

**Not audited; never use with real funds.** From the repository root:

```bash
scripts/oic-up.sh
```

It installs the pinned Rust toolchain, wasm-bindgen and the console's
packages when missing, builds everything, and on the first run asks once,
at a hidden prompt, for a new approver passphrase. It then runs the key
ceremony and bootstrap, starts the custody API (127.0.0.1:8787), the browser
approver on its own origin (`localhost:8788`) and the console
(127.0.0.1:4174), prints the console's one-time administrator code, and
opens `http://localhost:4174/setup` (use `localhost`, not `127.0.0.1`:
console passkeys belong to `localhost`). Later runs skip what is done and take
a few seconds. `scripts/oic-up.sh status` and `scripts/oic-up.sh down`
report and stop it.

- `OIC_NETWORK=testnet` (default) uses Sepolia, Solana devnet, Bitcoin
  signet and the XRPL testnet; `OIC_NETWORK=simulator` uses local chains, for CI and offline work.
- Without a terminal (CI, Amp orbs, Codespaces), set the
  `OIC_APPROVAL_PASSPHRASE` secret for the first run. The passphrase is
  never stored; you type it again only in the approver page, and only until
  the first approval key is enrolled.
- People approve with a passkey, YubiKey or Ledger that they add under
  **Approvals** in the console. Two Admins sign off each key. Solana,
  Singularity and EVM transfers can be approved for 24 hours, and the console
  sends them once they have every approval. Bitcoin and XRPL transfers still
  need approval within a couple of minutes, then **Submit transfer**.
- In an Amp orb, `amp orb services ensure` runs the same thing from
  `.amp/services.yaml` and prints portal URLs for the console and the
  approver.

Verify: `scripts/oic-up.sh status` prints `custody API: up`, `approver: up`
and `console: up`.

The rest of this page is the manual recipe the script automates.

## Build, bootstrap and start

Prerequisites: Linux, Rust 1.95.0, mold, Bash, curl, jq, a native C/C++ toolchain
with CMake, and the workspace's locked native dependencies in the Cargo cache.
For the first dependency download, run `cargo +1.95.0 fetch --locked` with network
access. The build script uses `eto-build` when available; otherwise it defaults
to two build jobs (`CARGO_BUILD_JOBS` overrides this). Binaries always go under
this checkout's `target/debug`, regardless of `CARGO_TARGET_DIR`.
Build/download time is separate from setup time.
Run commands from the repository root:

```bash
bash scripts/local-stack/build.sh
export INSTALL="$HOME/.local/share/oic-local-trial"
```

Then bootstrap. **Run this command on its own, not as part of a pasted block:**
it prompts twice for a hidden passphrase, and a multi-line paste feeds the next
pasted command into that prompt.

```bash
bash scripts/local-stack/bootstrap.sh "$INSTALL"
```

To run bootstrap without a prompt (for scripts), export
`OIC_LOCAL_APPROVAL_PASSPHRASE` first; the script uses it when set. Finally:

```bash
bash scripts/local-stack/start.sh "$INSTALL"
```

Bootstrap builds both binaries, prompts for a new approval-key passphrase
(at least 12 bytes), and calls the existing `oic-approve keygen` CLI. Only the
public approval key reaches the server. The encrypted key remains in
`$INSTALL/independent/approver.json`. Bootstrap refuses a provisioned
installation; never delete stores or bootstrap again to resolve payment
uncertainty. If bootstrap itself failed **before** it printed `Provisioned`
(for example a short or mismatched passphrase), nothing was provisioned yet:
delete the install directory and run bootstrap again.

Start stays in the foreground, binds **127.0.0.1:8787**, and writes
`$INSTALL/server.json` with its PID/address after reopening all stores. In another
terminal, `bash scripts/local-stack/stop.sh "$INSTALL"` checks that PID's actual
executable and state path before sending SIGTERM. `restart.sh` performs that
stop and starts in the foreground again. A per-state process lock prevents a
second writer. SIGTERM drains HTTP requests; the tests also exercise abrupt
process death, not only graceful shutdown.

## Keep credentials separate

Bootstrap creates private mode-0600 handoff files in `$INSTALL/handoff`:

| File | Authority |
| --- | --- |
| `console.json`, `console.env` | Read, Propose (also for the signed-in member), Submit and Manage users for the local vault; no approval |
| `reader.json` | Read only |
| `approval.json` | Read and ingest signed approval grants; not a signing key |
| `administrator.json` | Read, Administer, Recover for the local vault: configuration proposals, vaults, wallet enrollment, freeze/halt routes; not an admin signature |
| `auditor.json` | Read and Audit for the local vault: event replay, audit export, webhook subscriptions |
| `operator.json` | Local simulator mutation only; not an API approval/admin vote |
| `trust.json`, `catalog.json` | Public trust configuration and enrolled catalog |

For the separately owned local Next console bridge, load **only** `console.env`
into the local server's environment — source the file rather than retyping it
(the token value is generated per install):

```bash
set -a; source "$INSTALL/handoff/console.env"; set +a
```

It contains exactly two variables: `OIC_CONSOLE_CUSTODY_ORIGIN`
(`http://127.0.0.1:8787`) and `OIC_CONSOLE_CUSTODY_TOKEN` (the local
Read/Propose/Submit bearer).

The console's governance screens (policy and destination proposals, freeze,
halt) use the separate `administrator.json` bearer as
`OIC_CONSOLE_CUSTODY_ADMIN_TOKEN`, and its webhook screen uses the
`auditor.json` bearer as `OIC_CONSOLE_CUSTODY_AUDIT_TOKEN`. Both are held
server-side like the console token; `scripts/oic-up.sh console` sets them from
the install's handoff files. Calling the custody API directly:

```bash
ADMIN_TOKEN=$(jq -r .token "$INSTALL/handoff/administrator.json")
curl -sS -H "authorization: Bearer $ADMIN_TOKEN" -H 'content-type: application/json' \
  --data @destination-v2.json http://127.0.0.1:8787/v1/destinations/proposals
```

The bearer only reaches the routes; approving a proposal still needs the
administrative quorum's Ed25519 signatures over its `signed_hash`, and a
freeze needs a designated responder's signature.

### Development-only governance helpers

> **Development only.** Bootstrap keeps the three local administrator keys
> and a freeze-responder key in `$INSTALL/state/development-admin-keys.json`
> (mode 0600, inside the 0700 state directory, never in `handoff/`). A real
> deployment never lets a server hold administrator or responder keys: each
> administrator signs on their own device. These keys exist only so a single
> machine can exercise the whole flow with simulator funds. Do not copy them
> anywhere, and do not use these routes as a model for production.

With the `administrator.json` bearer, these local routes sign exactly the
object they submit with those keys, then apply the same checks as the public
`/v1` route (scope, quorum, delay):

| Route | Does |
| --- | --- |
| `POST /local/v1/vaults` (body: vault) | Provisions the caller's credential for the new vault id, then `POST /v1/vaults` |
| `POST /local/v1/configuration-proposals/{id}/approve` (body: `{"credential_id":"local-admin-1"}`) | That admin signs `signed_hash`; same as `POST /v1/configuration-proposals/{id}/approvals` |
| `POST /local/v1/vaults/{id}/freeze`, `POST /local/v1/halt` (body: `{"reason":"..."}`) | The responder signs the `FreezeProposal`; same as the `/v1` freeze and halt |
| `POST /local/v1/vaults/{id}/unfreeze`, `POST /local/v1/halt/lift` (body: `{"at_commit_sequence":n}`) | `local-admin-1` and `local-admin-2` sign the `UnfreezeProposal` of the freeze committed at `n`; a freeze with another commit point is refused with 409 |

A proposal needs two approvals (`local-admin-1`, `-2`, or `-3`). The local
policy has no privilege-expansion delay, so the second approval activates it;
`POST /v1/configuration-proposals/{id}/activate` then returns it unchanged.
For example:

```bash
ADMIN="authorization: Bearer $(jq -r .token "$INSTALL/handoff/administrator.json")"
ID=$(curl -sS -H "$ADMIN" -H 'content-type: application/json' \
  --data @destination-v2.json http://127.0.0.1:8787/v1/destinations/proposals | jq -r .proposal_id)
for a in local-admin-1 local-admin-2; do
  curl -sS -H "$ADMIN" -H 'content-type: application/json' --data "{\"credential_id\":\"$a\"}" \
    "http://127.0.0.1:8787/local/v1/configuration-proposals/$ID/approve"
done
```

People can take these keys over (`services/local-stack/src/admin_people.rs`).
`POST /local/v1/admin-people` names one passkey per person, at least one more
than the quorum. After they sign, the install deletes its administrator keys
and the helpers above answer 409:

| Route | Does |
| --- | --- |
| `GET /local/v1/admin-people` | Who the administrators are, whether this host still signs, and what waits |
| `GET /local/v1/admin-changes`, `GET /local/v1/admin-changes/{id}` | What waits for signatures, freeze lifts and book corrections included |
| `POST /local/v1/admin-changes/{id}/signatures` | Takes one person's signature; the last one needed puts the change in force |

Installs bootstrapped before these keys or `administrator.json` existed have
neither: they keep working, and the helpers answer 409. Bootstrap a new
install to get them.

Do not copy the installation, approval/operator credentials, or approval keys
into browser storage, the console repository, Vercel, or a hosted demo.
The console bridge disables this integration under `VERCEL` or
`OIC_CONSOLE_DEMO=1`. Its `/console-api/v1` setup/watch-only behavior is separate.
Local bearer authorization is not institutional identity federation.

## Receive, fund fees, independently approve, send and export

The following is one EVM transfer. All amounts are **integer base-unit strings**:
DEV-ETH has 18 decimals; DEV-SOL has 9. Simulator `receive` and `fund_fees`
are separately labelled native faucets, not external deposits or approved
treasury funding workflows. Each control requires a unique stable command ID;
repeating that ID with the same contents is idempotent, different contents fail.

**Timing matters** for the exact-candidate intents this command makes (the
console's 24-hour transfers rebuild their candidate instead). A candidate embeds chain evidence with a short freshness
window (60 seconds for the approver here; the policy allows 120). The window is
measured from the evidence's `observed_at` timestamp, captured when the
candidate is built at intent creation, and the evidence cannot be refreshed. If
it expires, approval and submit fail with `StaleEvidence`/`PolicyDenied`;
create a new intent, then approve and submit before its evidence expires. To
avoid typing a passphrase inside the window, export
`OIC_LOCAL_APPROVAL_PASSPHRASE` before creating the intent — `approve.sh` uses
it when set.

```bash
umask 077
req() { bash scripts/local-stack/request.sh "$INSTALL" "$@"; }
req reader GET /local/v1/catalog > "$INSTALL/catalog-live.json"
printf '%s\n' '{"id":"evm-receive-1","chain":"evm","action":"receive","amount":"100000000000000000"}' > "$INSTALL/control.json"
req operator POST /local/v1/controls "$INSTALL/control.json"
printf '%s\n' '{"id":"evm-fees-1","chain":"evm","action":"fund_fees","amount":"10000000000000000"}' > "$INSTALL/control.json"
req operator POST /local/v1/controls "$INSTALL/control.json"
printf '%s\n' '{"id":"evm-funding-finality","chain":"evm","action":"advance","blocks":8}' > "$INSTALL/control.json"
req operator POST /local/v1/controls "$INSTALL/control.json"

target/debug/oic-local-stack intent --catalog "$INSTALL/catalog-live.json" \
  --chain evm --id trial-evm-1 --amount 1234567 --max-fee 10000000000000000 \
  --out "$INSTALL/intent-evm.json"
OIC_IDEMPOTENCY_KEY=trial-evm-1 req console POST /v1/intents "$INSTALL/intent-evm.json"
bash scripts/local-stack/approve.sh "$INSTALL" trial-evm-1
req console POST /v1/intents/trial-evm-1/submit
printf '%s\n' '{"id":"evm-payment-finality","chain":"evm","action":"advance","blocks":8}' > "$INSTALL/control.json"
req operator POST /local/v1/controls "$INSTALL/control.json"
req reader GET /local/v1/status
req reader GET /v1/intents/trial-evm-1
req reader GET /v1/export > "$INSTALL/export.json"
```

`approve.sh` fetches the actual package using the separate approval bearer,
prompts for the encrypted key passphrase, runs `oic-approve approve`, displays
the independently decoded recipient/amount/fee/policy, requires confirmation,
then ingests the signed grant. The console bearer cannot ingest approvals.
The script refuses to overwrite saved packages/grants. If interrupted, inspect
the saved grant and server state before manually posting it; do not silently
create another approval. Evidence expires quickly; prepare and approve promptly.

For Solana repeat the same sequence with `chain:solana`, new stable IDs,
`--chain solana --id trial-solana-1 --amount 1234567 --max-fee 20000`, receive
`10000000`, and fee funding `1000000`. Advance 8 slots for funding and payment
finality. Inclusion alone does not release reserved exposure: the simulator's
finality depth must also pass. Use a new `--out` filename for each intent.

Restart after approval or after submit **before** advancing blocks: stop/start
the same installation, discover the intent with `/local/v1/intents`, then inspect
`/v1/intents/{id}`. Repeating submit for an already signed record rebroadcasts
only its stored transaction bytes. It must not create a new payment intent.

## HTTP contract

Requests use `Authorization: Bearer …`. Existing `/v1` routes retain their
actual typed JSON contracts. `POST /v1/intents` requires the caller's stable
`Idempotency-Key`; the request script passes it unchanged. Preserve JSON bytes,
integer strings and u64 values in proxies; do not round-trip through JavaScript
floating-point values. Bodies are bounded at 1 MiB. No CORS/browser-key endpoint
is added.

| Extension | Scope and response |
| --- | --- |
| `GET /local/v1/catalog` | Read: schema_version, profile, institution/environment/proposer/approver IDs; enrolled vaults, wallets, assets, versioned destinations, profiles, public keys, signed policy, event/authority verifying keys and backend_limits |
| `GET /local/v1/intents` | Read: array of persisted IntentId strings from authority state |
| `GET /local/v1/status` | Read: poll broadcaster, reconcile, return `balances` and signed `checkpoints`; balances include chain, head, wallet_balance, beneficiary_balance, holdings |
| `POST /local/v1/controls` | Separate operator bearer: `{id,chain,action,amount}` for `receive`/`fund_fees`, or `{id,chain,action:"advance",blocks:1..64}`; returns `{outcome,status}` |
| `POST /local/v1/signers/{participant}/halt`, `.../resume` (body: `{"reason":"..."}`) | Separate operator bearer, standing in for that signer's domain operator: a DEVELOPMENT domain-local halt, written to `halt-<i>.json` before it applies and kept across restarts. The halted signer refuses every session; the API signs with another threshold subset of the key, or answers `NODE_HALTED` before reserving anything when too few remain. It is not a freeze. `GET /v1/signers` shows it |

Catalog and intent discovery do not fabricate console-local custody truth.
`/local/v1/status` is an explicit reconciliation refresh, not a passive health
probe. `/v1/export` contains actual reconciler events/journal/checkpoints and
the D1 authority checkpoint. The event verifying key is public in catalog.

## Durable state and failure behavior

Keep the **entire state directory** together: authority/fence, signer one-time
ledgers and generations, sealed shares, coordinator operation log, broadcaster
submission log, reconciler store/event key, API SQLite/WAL, simulator seeds,
genesis, journal and floor. Reopening SQLite alone is not recovery. Missing
required state fails closed. Starting signers advances their generations.

The local simulator adapter journals real public simulator calls, including
unmined signed submissions. Before an effect, it scratch-replays prior calls,
validates the next call, fsyncs its hash-linked command/outcome and local floor,
then applies it. Reopen replays original seeds/times and checks outcomes/head
hashes. A partial final record is truncated; complete mismatches or rollback
below the retained local floor are rejected. An ambiguous write poisons that
process until restart. This is local crash durability, **not an independent
anti-rollback witness**, power-loss laboratory proof, or safe live backup tool.

Development fault options require explicit `start.sh "$INSTALL" --enable-faults`:

- Operator action `lose_next_submission_ack` loses the next RPC acknowledgement
  **after** its signed transaction is durably submitted. Inspect submission
  uncertainty; recovery may rebroadcast identical bytes only.
- Add `--fail-after-release` to lose a signer response after actual release/share
  output. On restart `ISSUANCE_UNCERTAIN` stays visible, exposure stays reserved,
  and submit refuses fresh signing. There is no automatic reset/retry button.

## Check the D2 development path

The one-command check builds and runs four actual TCP Simplex replicas, two
authenticated native HTTP nodes, provisioned release WASM and Chromium's virtual
WebAuthn authenticator. It checks both chains sequentially, including approval
confirmation from certified history and retained-floor journal recovery. It is
an automated development check, not an unattended approver or production setup.

In addition to the native prerequisites above, install the Rust 1.95.0
`wasm32-unknown-unknown` target, `wasm-bindgen-cli 0.2.117`, Node and Playwright
with its Chromium browser. The script checks these prerequisites but does not
install global tools or download dependencies. Set `PLAYWRIGHT_MODULE` to an
absolute module path if Playwright is not installed in this checkout.

Run from any directory, using a **new private output directory**:

```bash
PLAYWRIGHT_MODULE=/absolute/path/to/playwright/index.mjs \
  bash /absolute/checkout/scripts/local-stack/check-d2.sh \
  "$HOME/.local/share/oic-d2-check-1" both
```

Use `evm` or `solana` instead of `both` for one chain. The check uses checkout-local
`target/`, locked offline builds and the mandatory Commonware BETA gate for
WASM. It uses `eto-build` when available, otherwise two build jobs by default.
Run one check at a time: the temporary browser proxy uses localhost port 4317,
and native fixture evidence expires after 900 seconds. Long build queues can
exhaust that evidence window; failures remain failures, not automatic retries.

Each chain's output contains `native.log`, `web-build.log`, `browser.log`,
`install-check.log`, the `web/` build and `evidence/`. Evidence includes the
browser verdict, token-free HTTP records, screenshots, `approval-observed.json`,
`journal-replay.json` and `SHA256SUMS`. **The output also contains insecure test
private keys, session tokens and confidential journals** under `native/`; do not
publish the entire directory or reuse these credentials. The script refuses
existing directories, stops its native child on failure/interruption, and keeps
logs/state for diagnosis. A successful run also requires clean native shutdown
and actual journal reopen verification; a browser success alone is insufficient.

Only the explicit all-loopback development transport profile shortens connection
retry cooldown. Production transport defaults, authentication, quotas and
convergence checks are unchanged. The local provision digest and emitted build
manifest are consistency checks, **not independently authenticated installation**.
Chain inputs remain test fixtures and user verification remains virtual; these
checks do not qualify live-chain transfers, physical authenticators, production
trust/floor/session provisioning or complete RFC003 deployment.

## Validation and remaining limits

```bash
eto-build env RUSTFLAGS='-C link-arg=-fuse-ld=mold' cargo +1.95.0 test \
  -p oic-service-local-stack --locked --offline --test money_loop -- --nocapture
eto-build env RUSTFLAGS='-C link-arg=-fuse-ld=mold' cargo +1.95.0 clippy \
  -p oic-service-local-stack --all-targets --no-deps --locked --offline -- -D warnings
shellcheck scripts/local-stack/*.sh
```

The public TCP tests cover all four chains, independent signed grants, native
signature verification, full process death/reopen while approval and submission
are pending, economic balances/fees, signed export verification, lost RPC ack
recovery, and no signing retry after ambiguous release. They assert one payment
and no duplicate journal entries. They are not D2 consensus/runtime tests.

Supported scope is fixed native transfers to bootstrapped beneficiaries on two
simulators. No real RPC, tokens, arbitrary enrollment, production threshold ECDSA,
distributed signer administration (the signer halt above is one process's
stand-in for independent domains), supported FROST recovery ceremony (a
recorded drill demonstrates signing without one halted FROST signer, not
share recovery),
release packaging or complete RFC004 setup/migration UI is claimed. Simulator
journal limits are 20,000 commands and approximately 60 MiB; each new mutation
replays prior commands, so this is a bounded trial, not a scalable chain store.

### Testnet profile limits

**Not audited; never use with real funds.** `bootstrap --network testnet`
reads Sepolia, Solana devnet, Bitcoin signet and the XRPL testnet. Fund its
wallets the way the monitor can see:

- **Ethereum Sepolia: send ETH directly** from a faucet or wallet to the
  vault address. ETH that a contract forwards to the wallet (an internal
  transfer) changes the balance but is not indexed, because public RPCs do
  not trace internal calls; it opens a reconciliation-difference case. ERC-20
  `Transfer` logs are indexed either way.
- **Solana SPL tokens: send to the wallet's associated token account.**
  Custody holdings, monitoring and transfers all use that one account per
  mint. Tokens in any other token account the wallet owns are not counted;
  moving tokens out of the associated account counts as an outflow. Move
  tokens held elsewhere into the associated account to use them.
- **An SPL token enrolled later is watched from the next scan.** Once its
  admin quorum activates it, the stack adds the token's associated account
  to the Solana watch set and records the slot it joined at in
  `state/solana-watch.json`. Deposits after that slot reach the journal.
  A balance the account already held shows as a reconciliation difference
  until a signed correction posts it, so fund a new token after enrolling
  it.
- **XRPL testnet: fund the `r…` address from the XRPL testnet faucet**
  (`https://faucet.altnet.rippletest.net/accounts`). The key is FROST
  Ed25519 2-of-3 from the same `keys` ceremony. Native XRP only. The
  default beneficiary is a fresh account, so the first payment to it must
  be at least the account reserve; the adapter refuses a smaller one.
  `OIC_TESTNET_DESTINATIONS` takes an `"xrpl"` classic address.
- **A `keys` ceremony from before XRPL was added stays valid.** Its three
  keys provision an install without XRPL. For XRPL, run `keys` with a new
  state directory.
- Provider URLs (`OIC_SEPOLIA_RPC_URL`, `OIC_SOLANA_DEVNET_RPC_URL`,
  `OIC_BITCOIN_SIGNET_ESPLORA_URL`, `OIC_XRPL_TESTNET_RPC_URL`) must be `https://`; plain `http://` is
  accepted only for a node on this machine (a loopback address or
  `localhost`).

Verify: `cargo test -p oic-service-local-stack --lib` (the `live::tests`
cover the Solana watch source and the URL check). With network access,
`cargo test -p oic-service-local-stack --test testnet_xrpl -- --ignored`
runs one faucet-funded XRPL testnet payment through the ceremony,
bootstrap, coordinator, broadcast and reconciliation.

Continue with the [independent approval client](approval-client.md),
[network integration contracts](signer-network.md), or
[development checks](development.md).
