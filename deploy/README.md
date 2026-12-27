# Deploying the reference topology

`oic-node` (in `services/node-runner`) runs any role of the reference
topology — three signers, one authority, one gateway, one witness — from a provisioned
node directory. This directory holds the deployment artifacts around it.

**This is a development-profile deployment.** It qualifies the production
transport across real processes and real per-node addresses, but shares
are sealed in software, the roster is signed by locally generated admin
keys, and nothing here is an audited production setup. See
`docs/multi-host-transport.md` and `THREAT_MODEL.md` before promoting any
of it.

## Provision

```sh
oic-node provision --out /var/lib/oic \
  --address 10.0.0.10:7420 --address 10.0.0.11:7420 --address 10.0.0.12:7420 \
  --address 10.0.0.13:7420 --address 10.0.0.14:7420 --address 10.0.0.15:7420
```

Six directories result: `node-0..2` (signers), `node-3` (gateway),
`node-4` (authority), `node-5` (witness). Each holds the signed roster, the admin set, and
that node's secrets (0600, directory 0700). Move each directory to its
host; nothing outside it is needed. `provision` generates no chain key and
never holds a share. Once the topology converges, run
`oic-node ceremony --base <topology>` (with access to each signer's
`core.sock` and `converged-peers.bin`; it waits until every signer sees
every other signer): the running signer cores generate the key among themselves
over `mpc.ceremony` (channel 21), each keeping only its own sealed share in
`<node>/keys/`, and the development admins enroll it (material enrollment
epoch 2, written to each signer's `roots.bin`). Signer cores load the key at
every later start. Run it once; a second run for the same key is refused.
The round-2 dealing encryption still needs specialist cryptography review
(`docs/signer-network.md`, "Networked key generation").

## Run

- **Docker (one host, one IP per node):** `deploy/docker/qualify.sh`
  provisions, starts the topology with distinct container IPs, proves
  convergence from the gateway's view, runs the key ceremony (the
  `ceremony` service), and tears down. `compose.yaml` is
  the long-running variant of the same topology.
- **systemd (one or more hosts):** install `deploy/systemd/oic-node@.service`
  and start `oic-node@<node-dir>` per host, one instance per provisioned
  directory.
- **Health:** `oic-node run --check --dir <gateway dir>` exits 0 once every
  signer answers a status probe and the authority answers RPC. Budget for
  the cold-start cooldown cycle either way: measured convergence was 109
  seconds with one IP per container and 98 to 216 seconds across runs
  with a shared IP.

## Emergency halt

`oic-node halt --base <topology> --node N` stops signer `N` from
contributing to any session; `--unhalt` resumes it (RFC 0003 §10.1). The
command is signed by the administrator credential the roster lists for
that signer's trust domain (signer `i` is administered by
`dev-admin-{i+1}` in this topology); a credential of another domain is
refused with `InvalidSignature`. It needs no authority or consensus.

After the signer persists the command, `halt` raises
`<topology>/halt-floors/node-N` to its sequence. Every signer runs with
`--halt-floor` pointing at a copy of that file and refuses to start
(`RecoveryRequired`) when its own halt file is below the floor, so
restoring a node snapshot taken before a halt does not resume it. Copy
the raised floor to the signer's host after each halt or unhalt (compose
mounts it directly). Verify with
`cargo test -p oic-service-node-runner halt_issuer`.

## Witness

The authority publishes its signed checkpoint to the witness on channel 30
every five seconds (RFC 0003 §6.2). The witness records each new one in
its journal and keeps two files in `<topology>/witness-retained/`: its
journal floor (`floor`) and the newest authority checkpoint
(`authority-checkpoint`). Run the witness with `--retained <that dir>` and
the authority with `--witness-checkpoint <that dir>/authority-checkpoint`.
On every start the authority opens its store against that checkpoint and
refuses (`RecoveryRequired`) a store older than it, so restoring the
authority's whole directory from a snapshot is caught even though its own
high-water mark was restored too. Copy the file to the authority's host
when the witness runs elsewhere (compose shares the volume). Two
conflicting checkpoints for one commit sequence quarantine the witness
and are kept as evidence. Verify with
`cargo test -p oic-service-node-runner provisioned_witness` and
`cargo test -p oic-service-signer-net --test witness`.

## Recovery

Gateways restart freely, and the authority reopens its durable store on
restart. A signer does not: `Signer::open` bumps the persisted instance
generation on every open (`crates/signer/src/lib.rs:91`), and the roster
pins each signer's generation, so a restarted signer-core is refused with
`StaleGeneration` (`services/signer-core/src/lib.rs:131`) until an admin
quorum commits a roster that approves the new instance. That refusal is
the anti-clone defense working, not a defect.

Readmission is an administrative act, and `oic-node readmit --base
<topology>` runs its development ceremony: it pins every signer's next
instance generation from its durable store, advances the roster epoch,
signs the update with two of the three provisioned admin keys, and
stages it in every node directory. Restart the fleet onto it and the
refused signer is a member again. The ceremony keys sit in
`admin-ceremony/` only because this is a one-machine development
topology, and the authority commit reference self-attests with the
prior roster hash; production admins are people, and the reference
would name an authority log commit.

Readmission is planned downtime. Nodes read the roster only at start,
and nodes on different epochs refuse each other, so the fleet restarts
together and nothing signs during the roll. Live roster propagation
through the authority is the production follow-up that removes the
outage.

`services/node-runner/tests/topology.rs` drills the full sequence: the
unauthorized restart fails fast, the surviving two signers plus a
restarted authority pass `run --check --check-require 2`, and after the
ceremony and a rolling restart the topology reaches full three-signer
convergence on the new epoch.
