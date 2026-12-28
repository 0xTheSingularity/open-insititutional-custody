# Production deployment

**Verdict today: no-go.** The software runs as one process on one machine
with all three signer shares in one directory, and its mainnet gate is
locked. Until three people take over the administrator keys, those are in
that directory too. It is not audited.

## Target topology

| Host | Runs | Owner |
|------|------|-------|
| Signer 1, 2, 3 | one signer each | three different people, each with sole admin access to their host |
| Gateway | API, coordinator, console, approver page | operator; holds no share |
| Authority | release authority | second person |
| Witness | checkpoint witness | third person, not the authority's owner |

This topology cannot move funds yet:
[signer-network-live-chain.md](signer-network-live-chain.md).

## What can run today (development, one host)

```sh
OIC_SINGULARITY_GENESIS=48e8a6FHB3CANQetLYE83frAu5zUy12uBiE75bdq5tYo scripts/oic-up.sh
scripts/oic-up.sh status
scripts/oic-up.sh down
```

Set the same genesis on every run. The install is `$OIC_HOME`, by default
`~/.local/share/oic-testnet`. One compromised account on that host can sign.

## Key ceremony

Today: `scripts/oic-up.sh` runs `oic-local-stack keys` once (all shares on one
host) and creates one approver key with `oic-approve keygen`.

For production (needs the code above): each owner generates their keys on
their own host, the three compare the roster hash over a second channel, then
`oic-node provision` and `oic-node ceremony --base <dir>`. As built,
`provision` generates every secret on one machine, so it does not satisfy
this.

## Adding a payee

1. Propose it (`POST /v1/destinations/proposals`) and approve it with the
   administrator quorum.
2. Once active, the signers must still enrol it:
   `POST /v1/material-enrollment/proposals` with `{"min_signatures":2}`, then
   approve that proposal too. Until then the payee is not offered and cannot
   be paid. An enrolment that adds a payee waits out the widening delay.

The console has no screen for either proposal yet. On the one-host
development stack, the second step is (same for a payee approved before this
step existed; no new address is needed):

```sh
auth="Authorization: Bearer $(jq -r .token "$OIC_HOME/handoff/administrator.json")"
json='content-type: application/json'
api=http://127.0.0.1:8787
id=$(curl -sf -H "$auth" -H "$json" -H 'idempotency-key: enroll-payees' \
  -d '{"min_signatures":2}' $api/v1/material-enrollment/proposals | jq -r .proposal_id)
for admin in local-admin-1 local-admin-2; do
  curl -sf -H "$auth" -H "$json" -H "idempotency-key: approve-$admin" \
    -d "{\"credential_id\":\"$admin\"}" $api/local/v1/configuration-proposals/$id/approve | jq .state
done
```

It enrols every active payee the signers do not hold, so check `diff` in the
first reply before approving.

## Backup and recovery drill

- Stop the stack, then copy the whole `$OIC_HOME` (encrypted, offline). The
  storage key is inside it, so a copy is as sensitive as the wallet.
- A copy of a running install is not a backup.
- **Never start an old copy beside, or after, a newer one.** The rollback
  marks are inside the copy, so it cannot tell it is old and may reuse
  one-time signing state. Restore only the newest copy, when the original is
  gone, then reconcile balances against the chain before signing.
- Drill on a throwaway install: copy, delete, restore, start, send a test
  transfer on a test chain. Record lost-signer drills with
  `POST /v1/recovery-drills`; they go stale when the key changes or the
  process restarts.

## Monitoring and alerts

There is no metrics or alert endpoint. Until there is, a cron job on another
host should alert on:

- `scripts/oic-up.sh status` exiting non-zero;
- `GET /local/v1/status` (reader token) failing, or `refresh_failed` in its
  reply not null;
- the line `deposits are not being counted` in `$OIC_HOME/run/stack.log`;
- an open reconciliation case;
- the wallet's chain balance differing from the journal
  (`/v1/wallets/{id}/chain-balances` against `/v1/wallets/{id}/balances`).

## Deposits and restarts

- Each scan re-reads the last 20,000 slots, so a transfer the endpoint lists
  late is still counted once. One listed later than that is missed; the
  balance check above is what catches it.
- If the endpoint disagrees with the wallet's records, counting stops with an
  error and resumes by itself when the endpoint answers correctly. Do not
  edit state files.
- While counting is stopped, sending still reads the chain tip, but the wallet
  only lets you send what its journal has counted, and it does not journal
  the outflow until scanning resumes (from the code; not tested).

### When the endpoint no longer has the history: re-anchor

An endpoint keeps only so much history. `rpc.thesingularity.so` keeps real
block hashes for about 150 blocks; older blocks come back with a placeholder
hash and no transactions. A wallet restarted after that window cannot verify
its records and stays stopped. The administrators can move the scan to a
recent finalized block:

```sh
python3 scripts/local-stack/reanchor.py <install directory>
# the script's tests: a fake API, no install, no keys
python3 -m unittest discover -s scripts/local-stack -p 'test_reanchor.py'
```

- It shows the chain, wallet and address first; with more than one chain to
  choose from, type one or pass `--profile`.
- It says whether the chain holds more or less than the journal. It asks for
  the reason and for each difference in base units, and signs with
  the install's development administrator keys. Set `OIC_API_PORT` if the API
  is not on 8787.
- The journal is not rewritten. What moved in the skipped range is never
  scanned; it appears as a difference case and becomes spendable only when you
  sign the correction, which the script offers next. To do only that step,
  add `--correct`.
- It is refused while any operation is signing or awaiting finality, when the
  new block's hash is not a valid recent one, and when a balance changes
  between proposal and signature (propose again).
- All signatures must arrive while the new block's hash is still valid, about
  150 blocks. Administrators on separate devices would need a longer window.
- Compare the chain balance with an independent source before you sign: the
  endpoint is the only witness for it.
- On an endpoint that keeps this little history, a later restart can need
  another re-anchor. A chain node that serves real historical blocks ends this.

## Upgrade and rollback

1. Run the new build against a throwaway `OIC_HOME` on other ports
   (`OIC_API_PORT`, `OIC_APPROVER_PORT`, `OIC_CONSOLE_PORT`).
2. `scripts/oic-up.sh down`, copy `$OIC_HOME`, then `scripts/oic-up.sh`.
3. Roll back the **binary only**, keeping the current state. If the old binary
   refuses the newer state, stay on the new one and fix forward. Restoring the
   pre-upgrade copy is safe only if nothing was signed after it was taken.

## Incident and halt

1. Halt everything: console global halt, or `POST /v1/halt`.
2. Stop one signer: `POST /local/v1/signers/{participant}/halt` with
   `{"reason":"..."}` (operator token); on a signer network,
   `oic-node halt --base <dir> --node N`.
3. If a key or host may be compromised, move funds to a new wallet before
   investigating. Keep the state directory for evidence.
4. Lifting a halt needs the administrator quorum (`POST /v1/halt/lift`).

## Go / no-go

Done:

- [x] Threshold signing with policy, approval and destination checks
- [x] Halt and freeze
- [x] Late-listed deposits counted once; wrong old blocks refused visibly
- [x] Administrator-signed re-anchor when the history is gone
- [x] Readiness page reports evidence and fails closed
- [x] Administrator and approver keys held by people: passkeys, YubiKeys or
      Ledgers, taken over from the install on Team & access
- [x] Slack and email alerts for transfers, and for the wallet or its chain
      stopping (Cloudflare host)
- [x] Console screens for payment addresses and the records signers need

Code still missing:

- [ ] Signer network that moves funds on a live chain
- [ ] Rollback witness outside the signing host for the one-host stack
- [ ] Metrics
- [ ] Mainnet use of Ethereum, Base, BNB and Solana (the wallet runs testnets
      only)

Only people can do:

- [ ] Choose three signer owners and provide their hosts
- [ ] Independent security audit, including the key ceremony
- [ ] Review and sign-off of `services/local-stack/config/mainnet-gate.json`
- [ ] Run and record the restore and lost-signer drills
- [ ] Decide who is on call, and agree the halt and fund-movement authority

Real money goes in only when every box is ticked.
