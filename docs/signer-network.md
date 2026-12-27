# Run the signer-network tests

Exercise a Solana transfer with three separate signer-core processes, private
Unix sockets, and authenticated Commonware TCP connections. The chain is a local
simulator; these tests do not contact Solana devnet or spend funds.

This guide is for developers integrating the RFC003 D1 and D2 libraries. It is not a
production installation procedure or a claim that all RFC003 phases are complete.

## Prerequisites and command

Use Linux, a native C/C++ build toolchain including CMake, and Rust 1.95 or newer.
The network packages use edition 2024 and Commonware `=2026.9.0`. Other packages
retain their existing edition. Cargo needs registry access for the initial locked
dependency download. Tests bind ephemeral loopback TCP ports and create disposable
private files; no credentials, external RPC service, or environment file is needed.

From the repository root:

```sh
cargo test -p oic-service-signer-net --test network --locked
```

Three scenarios run. A fourth test is an ignored child-process entrypoint that
the scenarios invoke explicitly, not an unimplemented acceptance test.

Loopback startup retains Commonware's production per-IP handshake limits.
Read-only readiness probes share a five-minute budget. Mutation RPCs keep their
ten-second deadline and are never retried.

The D1 process tests, D2 consensus/signing tests and live browser example use
`Transport::start_loopback(context, config, PaddingProfile::Disabled)`. It rejects
any roster containing a non-loopback address and lowers only the peer connection
cooldown, to two seconds. Authentication, IP checks, handshake/channel quotas and
all deadlines stay unchanged. The loopback profile is not production startup
qualification: `start` and `start_with_padding` retain Commonware's recommended
production cooldown.

The loopback cooldown must stay longer than Commonware's one-second dial
interval. When idle, the dialer wakes at the next jittered dial time, clamped
between the dial interval and the cooldown. A one-second cooldown closed that
range, so nodes started together dialed on one shared one-second grid. Two peers
that dialed each other on the same tick then refused each other's handshake on
every retry, until the readiness budget ran out.

Startup is still slow. Every loopback peer shares 127.0.0.1, so each listener
admits one handshake per five seconds from all peers combined. In local runs on
four CPUs, the five-node D1 fixture converged in 8 to 56 seconds.

One process cannot qualify multi-host startup. The production profile
accepts a handshake only from the peer's registered address. A Linux
process dialing another loopback address sends from `127.0.0.1`. An
in-process "multi-host" roster on `127.0.0.x` addresses never converges:
the source check rejects every handshake, by design. The
`real_socket_unknown_key_foreign_namespace_and_unregistered_source_ip_do_not_connect`
test pins that rejection. Real multi-host qualification needs one process
per host address, in network namespaces or on separate machines. That in
turn needs the per-role node entrypoint planned in RFC 0002 Gate C.

Shutdown probes bind through `commonware_runtime::Network`, matching the actual
Tokio listener's address-reuse behavior. They also reject a second bind while
the listener is live. On Linux a plain `std::net::TcpListener::bind` can fail
because of TCP `TIME_WAIT` even after clean shutdown; that alone is not evidence
that a listener leaked.

| Scenario | Assertions |
| --- | --- |
| Native SOL transfer | Two selected child cores each produce one share after release; the third produces none. The simulator verifies the assembled transaction and credits the recipient. Durable ledgers bind consumption to the native payload; signed core audit chains verify. |
| Signer control unavailable | An actual network request times out before release. The reservation aborts, exposure clears, and no signer produces a share. |
| Release reply lost after commit | The real authority commits release but its response is withheld. The coordinator records `IssuanceUnknown`, retains exposure, and neither retries release nor aborts. No receipt reaches the cores, so they produce no shares. |

The signing key in these scenarios comes from offline fixture provisioning;
`networked_dkg_over_real_sockets_yields_one_key_that_signs` generates a second
key over the network instead (see "Networked key generation"). The parent
drops fixture signers before starting any network reactor. During the network run, only the child processes
load shares and participant private keys. Private fixture files contain sealed
share ciphertext, not plaintext shares. Fixture keys and sealing seeds are
development constants; they must never be used for real assets.

## Embedding responsibilities

The implementation is split across these libraries:

| Package | Interface and responsibility |
| --- | --- |
| `oic-membership` | `validate_roster` checks admin signatures, scope, linked epochs, activation anchors, key purposes, topology, trust-domain placement, and ACL ceilings. `SignedRoster::namespace()` derives the network namespace. |
| `oic-peer-wire` | Bounded canonical frames, participant-signed MPC messages, and typed session/authority RPC controls. Backend MPC types cannot use general serde or public/confidential encoders; Debug output is redacted. |
| `oic-node` | `Transport::start` runs Commonware lookup with roster admission, IP checks, per-channel sizes/quotas, and epoch/hash convergence. `sender()` returns a cloneable handle; sends always name one recipient. |
| `oic-service-signer-core` | `SignerCore::open`, `control`, `deliver`, `outbound_at`, and signed `halt`; private Unix IPC; local envelope verification, participant authentication, FROST package reconstruction, one-time state, and release gating. |
| `oic-service-authority-rpc` | `AuthorityEndpoint` supports local or networked D1 authority access. The server accepts authenticated gateways only on channel 12. No administration endpoint or mutation retry is added. |
| `oic-service-signer-net` | `Bridge` routes authenticated transport events to IPC or the authority handler. `Gateway` supplies remote authority and signer clients to `SigningCoordinator`. |

Supply Commonware's production Tokio `Runner` context and supervise its tasks and
socket binding. Run blocking coordinator/client calls outside the bridge reactor.
`Bridge::run` is a spawnable Tokio future. Stop it explicitly and await shutdown.
Transport submission acknowledges local acceptance, not delivery. Only directed,
idempotent MPC frames are retransmitted; Open, Reserve, and Release are not retried.

Provision and retain trust outside the network:

- Compare the genesis roster hash independently. For later epochs, supply the
  trusted active predecessor, authority-committed hash, and activation time.
  Lookup methods and quorum collectors assume the roster was validated first.
- Keep transport, participant, attestation, authority receipt, audit,
  administrator, approval, and share keys purpose-distinct. Constructors reject
  observable aliases; provisioning must compare keys not carried in their inputs.
- Open signer ledgers, generation stores, authority stores, and audit logs against
  their independently retained rollback floors/checkpoints. Local disk alone
  cannot detect whole-host rollback.
- Put IPC sockets in private mode-0700 directories. The server creates mode-0600
  sockets, bounds requests, and refuses to replace an existing endpoint.
- Supply a dedicated-key `FileAuditLog` to each core. Release output is withheld
  if its evidence cannot be fsynced. A local halt is signed by an administrator
  of the node's own trust domain (`sign_halt`; other domains' credentials are
  refused) and remains effective across restart. Pass the issuer's retained
  floor as `CoreConfig::minimum_halt_sequence`; `oic-node halt` keeps it in
  `<topology>/halt-floors/node-N` and `oic-node run --halt-floor` reads it.
- Restart transports, bridges, and RPC endpoints on roster activation. This
  implementation does not order or automatically apply roster updates. A removed
  participant still holds its share; removal alone is not cryptographic revocation.
- Reopening `Signer` advances its durable generation. The core refuses to start
  unless that generation matches the validated roster. Generation enrollment and
  ordered fencing are operator integration work, not an automatic restart path.

Attestations are available through `AttestationQuorum`. Its expected inputs must
come from trusted candidate, evidence, roster, and policy state. Only
`require_allow(now)` is an allowing gate; a reached Deny/RequireApprovals quorum
does not authorize anything. Disagreement is sticky within a collector and retains
both signed bodies. The caller must persist quarantine, alert, and conflict evidence.
This remains opt-in and never replaces signer-local evaluation.

## Verify replicated authorization locally

Run authenticated finalization, native re-execution, and signing-boundary tests
without a D1 receipt-signing key:

```sh
cargo +1.95.0 test -p oic-replicated-authority --test contracts --locked
cargo +1.95.0 test -p oic-replicated-authority --test runtime --locked
cargo +1.95.0 test -p oic-replicated-authority --test signing --locked
cargo +1.95.0 test -p oic-service-signer-core --test finalized --locked
cargo +1.95.0 test -p oic-service-signer-net --test consensus --locked
cargo +1.95.0 test -p oic-service-signer-net --test finalized --locked
```

`runtime` runs four genuine Simplex engines with marshal delivery on Commonware's
deterministic simulated network. A two-plus-two partition prevents release;
healing three replicas permits finalization. It also checks retained-floor restart,
keyless catch-up using an existing committee identity, and actor shutdown.

The signer-net `consensus` test uses four genuine engines over authenticated
Commonware TCP, with vote keys distinct from transport keys. A separately admitted
Signer starts after Release and catches up from genesis without a vote key or
committee impersonation. The signed ACL admits certificate channel 2 and
confidential block/backfill channels 4/5 to that Signer, and only backfill channel
5 in the reverse direction. Vote and consensus-resolver channels 1/3 remain
committee-only. `ConsensusHost::start_follower` requires this complete path.

The signer-net `finalized` test connects two independent keyless Signer followers
directly to private IPC cores through clones of their runtimes' `verified_log`
receivers. A reservation alone cannot start either core. After real finalization
of Release, participant-signed MPC messages traverse the same hosts' TCP channel
20; two cores produce a native FROST 2-of-3 Solana signature. The test independently
verifies Ed25519 and the assembled transaction, and reopens each audit floor's
certificate-backed history. IPC cores run in test threads here; the separate D1
test above supplies the multi-process isolation evidence.

`contracts` assembles real three-of-four certificates and rejects tampered blocks,
false execution roots, stale/gapped histories, and lost or rolled-back journals.
`signing` takes capabilities from a synced follower through native EVM and Solana
signature verification. Those two native keys are development one-of-one fixtures,
not a threshold-signing claim.

For embedding, provision the genesis and roster independently, construct
`FollowerConfig` with an independently retained `FinalizedFloor`, and consume only
`Follower::verified_log()` or `Running::verified_log`. The latter publishes `None`
at genesis and a process-local `VerifiedLog` after authenticated re-execution and
sync. `Running::progress` is unsigned status and cannot authorize signing.

Commonware may finalize an ancestor through a descendant certificate without
ever producing a certificate at the ancestor's own height. The follower checks
the real descendant certificate, every parent hash/height and each native state
transition, then syncs the entire checkpoint before publishing its certified tip.
The journal retains that ancestry for replay and checks independent floors even
inside a checkpoint. Marshal redelivery must match its synced block digests.
Checkpoints are bounded to 256 blocks and 4 MiB of canonical journal bytes;
larger uncertified gaps fail closed rather than skipping execution. No fabricated
per-height certificate or peer-supplied state snapshot is used.

Configure a signer with `with_finalized_authority` before loading keys or opening
sessions. Pin its `LogAnchor`, minimum floor, and maximum view age. D2 mode rejects
D1 envelope/receipt entrypoints. `open_finalized_session` requires the exact
finalized Release, not merely a reservation or notarization; `release_finalized`
rechecks the current ordered approver enrollment and freshness before output.
Signer-core receives the local watch source through `with_finalized_log`; gateways
send `OpenFinalized`/`ReleaseFinalized`, never a claimed verified snapshot. Retain
each accepted floor outside the signer's rollback domain.

The current runtime pins one committee and execution registry. It refuses raw D1
reservation and observation commands; a proposer's claimed Allow or settlement is
not chain evidence. Ordered roster activation, committee handoff, and production
qualification remain unfinished. Class C data is encrypted at rest (`oic-at-rest`,
XChaCha20-Poly1305 under a per-node 0600 `storage.key`) in the D1 authority
snapshot (`FileAuthorityStore::open_sealed`), the gateway content store
(`oic_service_signer_net::content`), and every D2 partition that holds block
content: the follower's finalized journal and, through
`oic_replicated_authority::sealed_storage::SealedContext`, marshal's
finalized-block archive and its notarized, verified and certified block
caches. `FollowerConfig::storage_key` is mandatory; there is no plaintext
mode. `runtime::start` refuses (`RecoveryRequired`) D2 storage written in
plaintext before these archives were sealed, or sealed under another key,
and leaves it unchanged. No shipped binary runs the D2 runtime yet, so this
refusal, not a migration, covers older test deployments. Moving the refused
block-content partitions aside and provisioning them again recovers a node
only when its independently retained finalized floor is still genesis. Keep
the consensus vote journal (`<partition>-votes`) and the equivocation journal
(`<partition>-equivocations`) in place: they are not sealed, the runtime
reads them unchanged, and replaying the vote journal is what stops the
replica from casting a second, conflicting vote in a view it already voted
in. A genesis floor does not mean the replica never voted. If those journals
cannot be kept, do not restart the replica as a voter under the same key and
epoch.
`runtime::start` opens the follower journal before catch-up, and
`Follower::open` refuses a journal that ends below the retained floor
(`RecoveryRequired`), so an empty replacement cannot start a node whose
floor is above genesis. Restoring sealed, authenticated history up to that
floor is not available yet; such a node stays refused. Never lower or delete
the retained floor to get past this: the floor is what detects a rolled-back
journal. The certificate archive,
the consensus vote journal and the equivocation journal hold only digests,
votes and signatures (Class P). The RFC 0001/0002 services seal their own
Class C stores with the same crate when given a key (audit 0001-19):
`ApiStore::open_sealed` (every intent and record body in `api.sqlite`,
with rows keyed by an HMAC tag of their id rather than the id itself),
`FileOperationStore::open_sealed` (coordinator journal),
`OperationsStore::open_sealed` (reconciler snapshot) and
`FileSubmissionStore::open_sealed` (broadcaster journal, which holds signed
candidates). Journal lines are sealed one by one, so a torn tail is still
detected and dropped. The single-host development stack (`oic-local-stack`,
`oic demo`) creates `storage.key` when it provisions, loads it at every
start, and opens all five stores sealed, along with `provisioned.json`
(destinations). An installation provisioned before this is refused at
startup with `RecoveryRequired` and the fix: stop the server and run
`oic-local-stack seal-state --state <dir>` once. That command takes the
process lock, creates the key, and replaces each file atomically
(temporary file, fsync, rename, directory fsync) and `api.sqlite` in one
transaction followed by `VACUUM`. It can be rerun after an interruption
and leaves already-sealed stores unchanged. It changes nothing while the
state directory holds an `incomplete-bootstrap-*` directory without its
own `storage.key`: that is a testnet bootstrap retried before sealing,
set aside with plaintext stores, which never served. Move it out of the
state directory first. The local stack's chain
simulators are the simulated public chains, so they stay plaintext.

## Super wallet user keys in D2

Not audited; never use with real funds. Sign super wallet user keys
(`sw-user-key/<scheme>/<root>`, see `docs/super-wallet-user-share.md`)
through D1 only. A D2 signer-core refuses them on purpose:

- `OpenFinalized` carries no user round-1 commitment, so signer-core refuses
  it for a user key (`ScopeMismatch`), before the committee lookup and
  before any signer check. Accepting it would let `t` validators start a
  session for the user's address without the user side (ETO AC5).
- `OpenUser`, the open that does carry the user's commitment, is refused in
  D2 mode (`SessionRejected`).

The reason is the order of release and user approval. In D1 the
coordinator opens the user party before the authority's Release: the user
re-verifies the envelope and approves that exact session with its passkey,
and a user who declines aborts the job before issuance, so the reservation
is returned. D2 cores open sessions only after the Release is finalized,
and from that point D2 treats the operation as possibly issued
(`IssuanceUncertain`, exposure retained). A D2 user open would put the
user's approval after the point of possible issuance, so a user who
declines or is offline would leave a finalized release whose exposure stays
reserved until it expires. To support user keys in D2, the user's approval
and round-1 commitment must be ordered into the finalized reservation
first. That is a protocol change, and it has not been made.

`oic_signer::Signer::open_finalized_session` itself starts user sessions;
the refusal is in signer-core and in `FinalizedCoordinator`, which has no
user party.

Verify: `cargo test -p oic-service-signer-core --test finalized d2_refuses`

## Settle D2 reservations from chain observations

Not audited; never use with real funds. D2 replicas cannot read a chain, so they
settle a reservation only on signed observations from chain observers pinned in
the execution registry:

1. Pin the observers in `Registry::settlement` as a `SettlementTrust`: each
   observer's node id and Ed25519 key, and the number of distinct observers that
   must agree. Choose observers with different chain providers and set the
   threshold above the number you assume may lie. The registry is in the genesis
   state hash, so changing observers is a new deployment.
2. Run one `oic_service_signer_net::settle::ChainObserver` per observer, each
   with its own `ChainClient`. It signs a `Finalized` or `DefinitivelyInvalidated`
   observation only when every one of its sources shows exactly that observation
   (`observe` at the profile's finality commitment, or `prove_invalidation` over
   the family's possibly issued signed bytes).
3. On the gateway, build a `settle::D2Lifecycle` from the D2 `Submitter`, the
   gateway follower's `progress`, the observers, the pinned trust and the
   broadcaster's `SubmissionStore`, and pass it to
   `oic_service_broadcaster::ChainBroadcaster::new`. Call the broadcaster from a
   blocking thread. Its `submit`, `poll` and `resolve_unknown` work as in D1;
   each observation becomes a `Command::RecordObservation` with the family's
   next sequence number, resubmitted until finalized. Finalized state keeps the
   identity of the observation applied at each sequence
   (`ObservationLog::entries`), so when another gateway took the sequence first,
   `D2Lifecycle` resubmits at the next one instead of reporting success.

Every replica checks the sequence number (a resubmitted copy never applies
twice), that a transaction-naming observation names the transaction
`RecordSignature` ordered, and, for settling observations, the observer quorum
and the profile's finality commitment. Observers agree on a `Finalized`
settlement when its transaction, inclusion block, result and fee agree
(`same_settlement`); the read-time `effects_hash` may differ, because the EVM
adapter hashes a receipt that includes its growing confirmation count. A
`DefinitivelyInvalidated` observation needs every attestation to list the
target's ordered signed-transaction hash in `proven_transactions`, so a proof
over an expired sibling cannot release a live replacement; before
`RecordSignature` is ordered no invalidation applies. It then runs the same
`record_observation` transition as D1, so ledger entries, fee attribution and
sibling invalidation match D1. `Submitted`, `Included`, `Reorged` and `Conflict`
only move the lifecycle or quarantine the family and need no attestations.

An observer that signs two contradicting settlements for one candidate is
reported with `Command::ReportObserverEquivocation`; `D2Lifecycle` does this
when an observer's new attestation contradicts one it signed earlier. Replicas
verify the pair (`ObserverEquivocation::verify` works offline), keep it once in
`ReplicatedState::observer_equivocations`, and quarantine the family.

```sh
cargo test -p oic-replicated-authority --test contracts d2_settles_only_on_an_observer_quorum_like_d1 --locked
cargo test -p oic-replicated-authority --test contracts observer_equivocation_is_ordered_attributable_evidence --locked
cargo test -p oic-replicated-authority --test contracts finalized_observations_read_at_different_heights_are_one_settlement --locked
cargo test -p oic-replicated-authority --test contracts invalidation_settles_only_when_the_target_signature_was_proven --locked
cargo test -p oic-service-signer-net --test settle --locked
cargo test -p oic-service-signer-net --test finalized gateway_drives_the_d2_lifecycle_through_replica_submission --locked
```

Still open: observers run in-process with the gateway's broadcaster; there is no
peer-wire request for remote observer attestations. Settlement trusts the pinned
observers' chain providers, not a light client. Replicated state keeps observer
equivocations, but the witness export does not list them separately. Two
observers must name the same invalidation reason and state, so invalidation
proofs read at different heights do not form a quorum. A candidate whose
signature was never ordered cannot be invalidated in D2, so its exposure stays
reserved (fail closed).

## Witnesses and equivocation evidence

A D1 authority publishes its signed checkpoints to every roster witness with
`witness::publish_checkpoints` (channel 30, one named recipient at a time,
resent each tick because mailboxes may drop frames). `follow_witness` records
each new checkpoint and reports the newest in
`WitnessProgress::authority_checkpoint`. Retain that value outside the
authority's domain and reopen the authority with
`FileAuthorityStore::open_with_witness`, which refuses a store rolled back
below it. `oic-node` wires both ends: see `deploy/README.md`, "Witness".

A D2 replica keeps every Simplex fault it observes (`ConflictingNotarize`,
`ConflictingFinalize`, `NullifyFinalize`) as `EquivocationEvidence` after
verifying both votes, in a durable journal, and publishes the list on
`runtime::Running::equivocations`. Put it in `ExportArtifacts::equivocations`;
`verify_export` re-verifies each record against the genesis roster's D2
committee and names the faulty replicas.

## Networked key generation

Signer-core runs the FROST-Ed25519 DKG over `mpc.ceremony` (channel 21,
RFC 0003 §8.3, §13.3). Open each core with `SignerCore::with_ceremonies(provider,
key_store)`, grant channel 21 between signers in the roster ACL, and list the
key as a `CommitteeKind::Key` committee. Then call `ipc::Client::open_ceremony`
with a `CeremonyOpen` on one participant and poll `ceremony_status` on each
until it reports `Complete(descriptor)`. The net process only relays: the
bridge sends each queued `Outbound` on its channel and hands channel-21
arrivals to `deliver_ceremony`.

Every frame, including `CeremonyOpen` and `CeremonyResult{KeyDescriptor}`, is a
participant-signed `SignedPeerMessage` addressed to one participant. Round-2
dealings are also encrypted to the recipient's roster participant key:
ephemeral X25519 to the Ed25519 key's Montgomery form, a SHA-256 key derivation
and ChaCha20-Poly1305, bound to the roster, ceremony, key and both
participants. This is this repository's answer to RFC 0003 §19.5 and a
choice, not a reviewed standard: **it needs specialist cryptography review by Naman**
(Ed25519 participant keys reused for X25519, the SHA-256 key derivation, a
fixed nonce under per-message keys) before it protects real key material. A core
stores the key under `ceremony_key_paths(key_store, ..)` and loads it only
when all participants report the same descriptor. An equivocating peer, a
dealing that does not decrypt, disagreeing results, a local halt, or the
ceremony deadline abort it and wipe the round secrets.

`oic-node` uses it for the reference topology: `provision` generates no chain
key, every signer core runs with ceremonies enabled and a private
`<node>/keys/` store, and `oic-node ceremony --base <topology>`, run once the
topology converges, generates the key among the running signers and has the
development admins enroll it at material-enrollment epoch 2. Cores load the
key from their store at every later start.

The gateway check (`run --check`) proves only the gateway's links to the
signers, while every ceremony round crosses every pair of signers. Each
running signer node therefore keeps the peers its transport sees in
`<node>/converged-peers.bin`, and `oic-node ceremony`, `refresh` and
`repair` wait, within their `--budget`, until every signer sees every other
one before they open a ceremony and fix its 300-second deadline. With the
production transport profile on one address, those links can come up
minutes after the gateway check passes (issue #134).

## Share refresh and lost-share repair

The same channel runs a share refresh (`CeremonyProcedure::Refresh`: new
shares, same group key, members may be dropped) and the repair of one lost
member's share (`CeremonyProcedure::Repair { helpers, target }`) for FROST
Ed25519 (A33). Secret payloads (refresh round-2 packages, repair deltas and
contributions) use the same encryption as DKG dealings. A refresh needs a
roster key committee for the new epoch; on completion each core stores and
loads the new share, erases the stored old-epoch share, and journals
`signer.refresh_completed`. A repair target's core must not hold the key;
user participants (`sw-user:*`) are refused. Not audited; never use with
real funds. Details, tests and open items: `docs/share-refresh-and-repair.md`.

## Public extensions are bounded host capabilities

`ExtensionHost` binds extensions to the host's actual transport identity and
signed roster. Extensions reserve exclusive channels at or above 1024, use only
reviewed public witness messages, and have bounded nonblocking mailboxes, frame
limits, narrower role checks, and per-peer rolling quotas. Cloned send handles
share their quota. Shareholding nodes cannot host extensions.

`Bridge::with_extensions` retains and stops extension tasks. The host may explicitly
publish an already-verified, ordered D1 receipt through
`Gateway::publish_extension_record`; RPC replies are never implicitly published.
Acknowledgment means queued publication, not consumption or durable monitoring.
`ReceiptMonitor` is the reference read-only consumer. Run its real-socket and
flood-versus-authority-RPC contracts with:

```sh
cargo +1.95.0 test -p oic-node --test extensions --locked
cargo +1.95.0 test -p oic-service-signer-net --test extensions --locked
```

This public profile has no proposer, custom signing, or confidential-data grant
API. Native extension code is cooperative code, not a CPU, memory, filesystem,
or process sandbox. A TEE, durable extension replay, and an independent composition
review are not supplied by this API. The separate padding profile below does not
pad extension channels or grant extensions access to confidential/MPC data.

## Optional fixed-bucket transport padding

`Transport::start(context, config)` remains unpadded. Explicitly enable the local
profile on both endpoints with:

```rust
use oic_node::{PaddingProfile, Transport};
let transport = Transport::start_with_padding(
    context, config, PaddingProfile::FixedBucketsV1,
)?;
```

This wraps **only channels 10, 20 and 21**. Callers still send the original
`PeerFrameV1`/participant-signed point-to-point bytes. `Event.bytes` contains those
exact original bytes after transport unpadding. The inner frame version, roster
epoch, kind and length are checked structurally; signer-core still verifies
participant signatures, scope, generation, replay expectations and release gates.
No canonical CBOR, signature input, payload hash, Class S trait boundary, ACL,
quota, or native `ConsensusFrame` codec is changed. Channels 0–5, 11, 12, 30 and
extensions remain unpadded. Only named-recipient transport sends are available.

The V1 envelope is `OIC/PAD` plus version byte `0x01`, original frame length as
big-endian u32, original encoded frame, then zero padding. Its complete size is
the smallest fitting bucket: **1024, 4096, 16384 or 65552 bytes**. These lengths
exclude the node's fixed 43-byte routing prefix and Commonware's encrypted stream
overhead. The original length field is inside that encrypted stream.

The **padded** length must fit the existing signed channel ACL and absolute
65552-byte application limit on both send and receive. No cap grows implicitly.
An ACL below 1024 cannot send padded traffic. A 1012-byte inner frame fits the
1024-byte bucket; 1013 bytes needs 4096. The largest accepted inner frame is 65540
bytes (65524-byte body), because the padding header consumes 12 bytes of the
existing cap. An oversized declared length is rejected before allocation; decode
borrows the bounded original bytes. Nonminimal buckets, trailing bytes, nonzero
padding and wrong inner version/epoch/kind are rejected before event delivery.

This is **local configuration**, not peer-supplied trust or negotiated fallback.
Mixed padded/unpadded settings reject data before event delivery in either
direction, even if roster convergence succeeds. `send` still acknowledges local
submission only. Restart both endpoints with `FixedBucketsV1` to enable it, or
use `start`/`PaddingProfile::Disabled` on both to roll it back. Do not downgrade
automatically after a delivery timeout.

Run the wire boundaries and actual encrypted TCP contracts with:

```sh
eto-build env RUSTFLAGS='-C link-arg=-fuse-ld=mold' cargo +1.95.0 test -p oic-peer-wire --locked --offline
eto-build env RUSTFLAGS='-C link-arg=-fuse-ld=mold' cargo +1.95.0 test -p oic-node --test sockets padding --locked --offline -- --nocapture --test-threads=1
```

Tests compare unequal-sized native legacy/v0 Solana transaction vectors in equal
wire buckets, preserve exact canonical/signed frames, and reverify participant and
native signatures after real sockets. They also reject malformed, mixed-profile,
oversized and unauthorized traffic while valid traffic continues. These vectors
are not a threshold-protocol or live-chain execution test. Padding reveals bucket
membership and does not hide timing, count, direction, peers, sessions or traffic
correlation. No anonymity, traffic-analysis resistance, measured bandwidth budget,
TEE assumption, independent security review, or complete D3 qualification follows.

## Independent browser approval

`apps/approver-client` builds a separate provisioned Rust/WASM client. It verifies
real fixed-committee certificates, re-executes native blocks, decodes EVM/Solana
candidates, constructs the grant challenge and checks the WebAuthn assertion.
It confirms approval only after the exact grant appears in verified ordered
state, not after a gateway acknowledgement. See its [build, trust and HTTP
contracts](../apps/approver-client/README.md).

### Embed the authenticated node HTTP API

`oic_service_signer_net::http::NodeApi` exposes a running D2 node's synced
history and approval-only proposal intake. Construct it with the node's `Running`
handle, the same independently pinned `Executor`, provisioned `NodeCredential`s,
the exact installed approver origin, and an `oic_authorization_state::Clock`
(`SystemClock` for wall time). Its `router()` returns an Axum router; it does not
start a listener, terminate TLS, enroll users, or issue sessions.

| Request | Contract |
| --- | --- |
| `GET /v1/node/log?after_height=H&after_digest=D` | Authenticated read of one synced journal checkpoint after an exact cursor. Returns `{entries, tip, more}`. Each entry contains hex `block`, hex `finalization`, and optional oldest-first `ancestors`. |
| `POST /v1/node/approvals` | JSON encoding of the existing `Command::Authority(Approve)` only. Requires the session's bound credential, a valid native grant, current local ordered state, and the exact installed `Origin`. `202 {"accepted":true}` means local proposal-queue acceptance, not ordering or approval confirmation. |

Advance the cursor only after authenticating the certificate and replaying every
linked block locally. `tip` certifies the returned page, not an unsigned remote
head. Continue from that verified floor while `more` is true; paginate the second
source as well before comparing rollback floors. A checkpoint holds at most 256
blocks and 4 MiB of canonical journal data. Reads borrow at most two journal
records and never consume replay or mint a signing capability. The offset index
is rebuilt from authenticated replay and grows with the retained journal.

Each session grants access to the **entire confidential institutional log**.
Do not reuse a vault-scoped console token. Provision an unpredictable ASCII token
of 32–512 characters outside the router and give it only the SHA-256 token hash.
`NodeCredential::approver = None` permits reads only; `Some(credential_id)` also
permits submission of that enrolled credential's signed approvals. Enrollment,
signature, policy, freeze and freshness checks still run in native execution and
again during consensus execution. The router cannot Reserve, Release, sign a
transaction, or accept an unsigned state snapshot.

Send one `Authorization: Bearer` token or one `oic_node_session` cookie, never
both. The host owns session issuance, expiry and revocation; configure cookies as
HttpOnly, Secure and SameSite=Strict with a narrow path. Put production listeners
behind operator-managed mTLS/HTTPS. HTTP origins are accepted only for localhost
development. The router sends no-store and anti-framing headers and permits
credentialed CORS only for the configured exact origin. It bounds request bodies,
history queues and concurrent native preflights; a stopped runtime fails closed.
On an ambiguous POST response, reconcile verified history instead of retrying
the mutation automatically.

The default Chromium harness uses a native fixture bridge; it does not run
Simplex. The [opt-in live harness](../apps/approver-client/README.md#live-simplex--native-http--wasm--webauthn)
instead runs four real TCP consensus hosts and two independently replaying HTTP
nodes. Both EVM and Solana journeys verify actual endpoint checkpoints in WASM,
submit a virtual-WebAuthn approval once, and confirm only after its genuine
certificate is published. A barrier in the test proxy proves HTTP 202 and four
durable replica approvals alone cannot confirm the browser view. The native
example then reopens two actual journals against retained floors and verifies
the exact browser grant, state hash and genuine 3-of-4 certificates.

Browser refreshes stop after 64 pages. Cold installations can require repeated
explicit Verify actions, each continuing from the already-verified floor;
non-advancing pagination fails closed. These are development tests with virtual
authenticators and simulator evidence, not live-chain transfers or production
deployment. Independently authenticated installation, retained-floor provisioning,
physical authenticator validation and committee transitions remain required.

## Checks and current limits

```sh
cargo test --workspace --locked
RUSTFLAGS='--cfg commonware_stability_BETA' \
  cargo check -p oic-service-signer-net --lib --locked
```

CI uses Rust 1.95 and the Commonware BETA gate. The workspace's inherited Rust
1.85 declaration is not a verified workspace minimum: the existing locked `uuid`
dependency requires a newer compiler. Use 1.95 or newer for this composition.

| RFC003 area | Current boundary |
| --- | --- |
| N0/N1: pinning, admission, wire, transport | Implemented libraries, seeded Commonware simulation, and real-socket admission tests. |
| N2: D1 signing | Separate-process FROST/Solana simulator E2E plus core tamper/replay/forgery/halt checks. Not the complete A01–A12 matrix over a live chain. No production node launcher, automatic roster activation, or ordered generation-fence integration. |
| N3: attestations and audit | Signed attestations/quorums, fsynced signer evidence, Commonware witness journal, authenticated TCP checkpoint following, and offline export reconstruction. D1 checkpoint comparisons detect attributable conflicts, not consensus safety. |
| N4: D2 authority | Pure native re-execution, Simplex/marshal simulation and authenticated TCP, independent keyless followers, synced capabilities, IPC/FROST signing, and bounded Stateright composition. Fixed committee only; committee handoff remains unfinished. Chain observations settle through a pinned observer quorum (in-process observers; no remote observer protocol yet). |
| N5: hardening/extensions | Bounded public extension API, reference receipt consumer, real TCP flood/RPC tests, and opt-in fixed-bucket content/MPC padding. No TEE profile, traffic-analysis safety result, generic confidential extension grants, or upgrade/rollback qualification. |
| N6: browser approver | Provisioned Rust/WASM client, ordered enrollment, native candidate verification, authenticated D2 history/approval HTTP adapter, and live TCP Simplex-to-Chromium virtual-WebAuthn EVM/Solana journeys with actual journal replay. Signed installation, session/TLS provisioning and physical-device qualification remain outside these libraries. |

No security audit, consensus-safety result, production performance claim, or
production deployment follows from these tests. Production threshold ECDSA and
live-chain clients also remain outside the current implementation.

Continue with the [RFC003 acceptance matrix](../spec/rfc-0003-institution-operated-signer-network.md#17-acceptance-tests),
[development checks](development.md), and the [payment walkthrough](payment-flow.md).
