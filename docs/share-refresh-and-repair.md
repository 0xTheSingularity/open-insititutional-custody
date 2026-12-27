# Share refresh and lost-share repair (FROST Ed25519 and cggmp24 secp256k1, A33)

> **Not audited; never use with real funds.** Both procedures run the
> upstream `frost-core` 2.2.0 `keys::refresh` and `keys::repairable` code.
> Neither that code nor this composition (state handling, sealing, the
> ceremony wiring and its payload encryption) has had a specialist
> cryptography review.

RFC 0001 §6.1 allows `refresh_shares` and `recover_or_replace` only through
a reviewed backend protocol, and §7.4 separates them from key replacement.
This page covers what the FROST Ed25519 backend now does for acceptance id
A33 ("removed signer retains old material") and what it still does not do,
then the cggmp24 secp256k1 construction, which is this repository's own
and awaits Naman's specialist review.

## What it does

| Procedure | What changes | What stays | Backend calls | Ceremony |
|---|---|---|---|---|
| Refresh | Every share and verifying share; the key epoch goes up; members may be dropped | The group key `X_net`, the address, the threshold | `refresh_part1..3`, `run_refresh` (in process) | `CeremonyProcedure::Refresh` |
| Repair | One lost member's share is rebuilt | Everything: same share, epoch and descriptor | `repair_part1..3`, `run_repair` (in process) | `CeremonyProcedure::Repair { helpers, target }` |

`BackendDescriptor::supports_refresh` and `supports_recover_or_replace` are
now `true` for FROST Ed25519 and for cggmp24 secp256k1 (an unreviewed
construction, see "cggmp24 secp256k1" below), and stay `false` for the
development single-key backend. The single-instance trait methods
`refresh_shares` and `recover_or_replace` still return
`UnsupportedCapability`: both are multi-party protocols, so they run per
participant.

**Refresh** is a DKG over polynomials with a zero constant term. Each
recipient adds the identity point to the dealer's commitment itself, so a
dealer cannot deal a non-zero constant, and checks its sub-share against the
commitment. A refreshed member:

- refuses the old epoch from then on (`load_share` → `ResourceConflict`;
  `Signer::load_key` → `Conflict`), and its signer core erases the stored
  old-epoch copy once the refresh completes, so a restart loads only the
  new share. The epoch floor lives in memory: a restored backup of the old
  share would still load into a fresh instance (see "What is still open");
- keeps its newest epoch bound to the share set it loaded with
  `load_share`, also after `erase_key`: other share material at that epoch →
  `ResourceConflict`, an exact reload is accepted. A DKG output that was
  neither stored nor loaded (with `load_share` or `Signer::load_key`) does
  not bind its epoch: signer-core erases it when the DKG aborts, so the DKG
  can be run again at the same epoch. A DKG never starts while a key is
  loaded (`ResourceConflict`; erase it first, or refresh it), and a DKG
  output raises the retirement floor only once a signer loads it, so an
  aborted DKG never retires the epoch the signer serves, also after
  `erase_key`;
- re-shares only the share set refresh round 1 checked: if another share
  set of that epoch loads before round 3 or before the install, the refresh
  is refused (`ResourceConflict`);
- aborts its open sessions on the old epoch;
- refuses a removed member as a signing peer, and a stolen old share does
  not combine with new ones (aggregation names the culprit and returns no
  signature).

Registered super-wallet users keep their address; their `UserKeyView`
moves to the new epoch and public key package. A validator that holds a
per-user secret share for the key (a rotation addend, a company-escrow
share, a backup share or a held pending-rotation share) refuses the
refresh, because refresh would leave those shares with a removed validator.
Move such a key with the committee change (`reshare_deal` /
`reshare_receive`) instead, which re-deals them.

**Repair** uses the repairable threshold scheme: each helper splits its
Lagrange-weighted share into random deltas for the other helpers, each
helper sums what it receives into one contribution for the lost member, and
the lost member sums the contributions. The result is accepted only if it
matches the lost member's verifying share in the public key package that
every helper must report identically. A wrong delta or contribution aborts
the repair but does not name who sent it.

**User shares are never repaired.** A `sw-user:*` participant is refused as
the repair target and as a helper (`ScopeMismatch`), in the backend and in
signer-core, and a refresh ceremony that lists one is refused. Only the user
holds `a_u`; see `docs/super-wallet-user-share.md`.

## How to run it

As a signer-core ceremony (production path), after
`SignerCore::with_ceremonies(provider, key_store)` on every core, with two
prerequisites: grant channel 21 (`mpc.ceremony`) between the signers in the
roster ACL, and run a relay on every core (the signer-net bridge, or your
own loop) that sends what `outbound_at` returns and hands received frames
to `deliver_ceremony`. `open_ceremony` only queues frames and
`ceremony_status` does not deliver them, so without the relay a ceremony
never completes. See "Networked key generation" in
[`docs/signer-network.md`](signer-network.md) for the setup.

1. **Refresh.** Have the administrative quorum publish a roster with a
   `CommitteeKind::Key` committee for the new epoch (the old participants,
   or a subset of at least the threshold, same threshold). On one of its
   participants call `open_ceremony(CeremonyOpen { ceremony, procedure:
   CeremonyProcedure::Refresh, .. })`, where `ceremony` names the new epoch
   and committee. Poll `ceremony_status` on each until `Complete`. Each core
   journals `signer.refresh_completed` with the public key and the hash of
   the new public key package.
2. **Repair.** Start a replacement core for the lost participant with an
   empty key store. On one helper call `open_ceremony` with
   `CeremonyProcedure::Repair { helpers, target }` and the key's current
   epoch and committee. The target journals `signer.repair_completed`, each
   helper `signer.repair_helped`.

In process (tests and development): `run_refresh(&providers, &ceremony)` and
`run_repair(&helpers, &target, &ceremony)`.

## Tests

```sh
source ~/.cargo/env
cargo test -p oic-crypto-provider-frost-ed25519 --test refresh
cargo test -p oic-crypto-provider-frost-ed25519 --test user_share refresh_keeps_user_addresses_and_refuses_keys_with_per_user_shares
cargo test -p oic-service-signer-core --test ceremony
```

- `a33_refresh_keeps_the_group_key_and_old_shares_no_longer_combine`
- `a33_refresh_that_removes_a_member_cuts_off_its_share` (also shows that
  `t` old shares together still sign)
- `a33_lost_share_is_repaired_by_t_helpers_and_signs` (including a tampered
  contribution that is refused)
- `a33_user_share_participants_are_never_refreshed_or_repaired`
- `descriptor_declares_refresh_and_repair_but_one_instance_cannot_run_them`
- `refresh_keeps_user_addresses_and_refuses_keys_with_per_user_shares`
- `a33_refresh_and_repair_run_as_ceremonies_and_retire_old_shares`: three
  in-process signer cores refresh epoch 1 → 2 and then repair a lost member
  over signed, encrypted `mpc.ceremony` frames; checks agreement, storage,
  erasure of the retired share, journaling, user-share refusal, and
  signatures with `ed25519-dalek` `verify_strict`.
- Concurrency and state (PR #55 review): `a33_new_refresh_waits_for_the_pending_output`,
  `a33_abort_racing_round_3_never_leaves_deals_frozen`,
  `a33_round_3_refuses_a_source_epoch_loaded_after_round_1`,
  `a33_failed_run_refresh_releases_the_members_it_started`,
  `a33_installs_racing_sessions_and_registrations_leave_nothing_on_the_retired_epoch`,
  `a33_refresh_round_1_and_reshare_deal_do_not_deadlock`,
  `a33_abort_refresh_removes_only_its_own_run`,
  `a33_abort_repair_removes_only_its_own_run`,
  `a33_failed_run_repair_releases_the_helpers_it_started`,
  `a33_install_waits_for_round_2_to_consume_and_sign` (refresh test);
  `a33_refresh_core_that_misses_the_last_result_resumes`,
  `a33_installed_epoch_refuses_other_share_material`,
  `a33_stale_run_cannot_advance_a_new_run`,
  `with_ceremonies_refuses_a_provider_other_than_the_signers_instance`
  (ceremony test); `store_key_publishes_whole_and_retries_over_an_empty_epoch_directory`
  (`cargo test -p oic-service-signer-core --lib`).

## cggmp24 secp256k1 (EVM and Bitcoin): awaiting Naman's review

> **Not audited; never use with real funds. Awaiting Naman's specialist
> cryptography review.** cggmp21 and cggmp24 ship no share refresh:
> cggmp24's `key_refresh` module only regenerates auxiliary info (Paillier
> keys and ring-Pedersen parameters), not the secret shares. The procedure
> below is this repository's own composition of the committee-change
> reshare from `user_share.rs` (`reshare_deal`, `reshare_start`) and
> cggmp24's aux info generation. RFC 0002 §3 decision 1 asks for an audited
> ECDSA backend and no improvised wrappers, so this does not settle that
> decision; it only makes refresh and repair available for review and for
> testnets.

### Construction

A refresh is a reshare of the network key `X_net` at a higher key epoch
onto the same committee or a subset of it, with the same threshold `t`:

1. **Deal.** Each dealer `i` (at least `t` current members) deals its
   Lagrange-weighted share `λ_i·x_i` with a fresh random degree `t − 1`
   polynomial and Feldman commitments, at evaluation points `1..=n'` of the
   refreshed committee. For every super wallet user with a per-user ECDSA
   addend share `e_i` it deals `λ_i·e_i` the same way.
2. **Check and sum.** Each member checks every dealer's constant
   commitment against that dealer's public share (`λ_i·X_i`, and `λ_i·E_i`
   per user), checks its sub-shares against the commitments, and sums them
   into its new share `x'_j`. It then checks that the commitments sum to
   `X_net` and that every user's `A_u + D_u + X_net + τ_u·G` still equals
   the registered address key. `X_net`, every address and `t` stay the
   same; every share, public share and addend share is a point on a new
   random polynomial.
3. **Aux info.** The refreshed committee runs a new cggmp24 aux info
   generation (with its proofs), because a cggmp24 key share carries every
   member's aux info by position.

An old share lies on the old polynomial, so it does not combine with new
shares, and a member left out of the refreshed committee keeps only
material that no longer combines with anything (A33). `t` or more old
shares together still sign for `X_net`: refresh does not help after a
threshold theft (RFC 0001 §7.4 key replacement).

**Repair** is a refresh whose committee includes a replacement instance for
the lost member: it has an empty store, deals nothing, and receives
sub-shares from `t` helpers like every other member. Unlike FROST's
repairable scheme, every member's share changes and the epoch rises; the
group key and the addresses stay the same.

Questions for the review:

- The reshare has no complaint round and no agreement on the dealer set: a
  member that receives a bad sub-share aborts, and the ceremony is retried
  with other dealers. A dealer that sends different deals to different
  members is caught only by the checks in step 2.
- Fresh aux info for the whole committee on every refresh, versus reusing
  it for members that stay.
- Lagrange weights are taken over the dealer set. Each deal names the
  dealer set and the committee, and a member refuses deals that disagree,
  but members do not confirm to each other that they received the same
  deals (no echo or broadcast agreement).

### Lifecycle (same rules as FROST, A33)

| Step | Call (`Cggmp24Secp256k1Provider`) | Effect |
|---|---|---|
| Deal | `refresh_deal(key, dealers, committee)` | A reshare deal at the current threshold; refuses a committee member outside the current committee, a committee below `t`, and a key with a staged refresh |
| Run | `refresh_start(ceremony, old_public, deals, primes)`, then drive the messages | The finished step **stages** the output: it returns the descriptor and a sealed staged blob (`STAGED_FORMAT`; share and per-user records) to store durably, and does not install it |
| Freeze | (automatic) | From `refresh_start` until install or abort, user registrations, rotations and reshares under the key fail with `ResourceConflict`. The old epoch keeps signing |
| Install | `install_refresh(key, epoch)` once every member reports the same descriptor | Seals the user records to the per-user state file (when `with_user_state` is set; a failed write installs nothing and keeps the output staged), installs the share and user records, aborts open sessions of older epochs, retires the old epoch and returns the share sealed in the ordinary format |
| Abort | `abort_refresh(key)` | Drops a running refresh or a staged output and lifts the freeze |
| Resume | after a restart: `load_share` of the old epoch, then `resume_refresh(descriptor, staged_blob)` and `install_refresh` | A member that stopped after staging joins the members that already moved. The blob records the user state the refresh re-shared; the install refuses (`ResourceConflict`) when the member's user records have changed since (a registration or rotation after an abort or restart), so it never undoes them. A blob the decoder could not read back is refused at staging |
| Session start | (every signing session) | Rechecks the loaded epoch under the sessions lock, which the install holds while it swaps the key, so a session started during an install never signs with the retired share |
| Epoch binding | (every install) | Records the newest epoch and a hash of its share material: an older epoch, or other material at the newest epoch, is refused with `ResourceConflict`; an exact reload is accepted |

`staged_refresh(key)` reports the staged descriptor. `run_refresh` runs the
whole procedure in one process (tests and development). The sealing key is
derived from the instance seed, so a restarted instance must use its
original seed to open its staged blob.

`BackendDescriptor::supports_refresh` and `supports_recover_or_replace` are
now `true` for cggmp24. Signed rosters embed that descriptor, so after
upgrading, sign and activate a roster with the new descriptor before
signing resumes (as for FROST).

### Tests

`cargo test --locked -p oic-crypto-provider-cggmp24-secp256k1 --test refresh`
(about 7 minutes in debug; signatures are checked with `k256`, not the code
under test):

- `old_share_cannot_sign_after_refresh`: after a 2-of-3 refresh the new
  shares sign for the same key, the old epoch is refused, and an old share
  combined with a new one does not produce a valid signature.
- `aborted_refresh_resumes_from_its_staged_share`: a member that stops
  after staging restarts with its seed, reloads the old epoch, resumes from
  the staged blob and signs with the members that moved.
- `abort_refresh_lifts_the_freeze_and_a_new_refresh_completes`.
- `refresh_reshares_the_user_addends_and_keeps_every_address`: per-user
  addends are re-shared, every user address is unchanged, the user signs
  with two refreshed validators once it runs a new per-user aux
  generation, and the user share retired by an earlier rotation is still
  refused.
- `refresh_seals_the_reshared_user_records_and_a_restart_reloads_them`:
  with the per-user state sealed at rest (`with_user_state`), the install
  seals the re-shared records first, and a restarted validator reloads
  them.
- `lost_share_is_repaired_by_t_helpers_and_signs`.
- `descriptor_declares_refresh_and_repair`.

### Signer core, node and API wiring

- **Signer core.** `SignerCore::with_ecdsa_ceremonies(provider, key_store,
  primes)` runs `CeremonyProcedure::Refresh` and `::Repair` for a cggmp24
  key over `mpc.ceremony` (`services/signer-core/src/ecdsa_ceremony.rs`).
  Every committee member deals in a refresh; in a repair the helpers deal
  and the target joins the refresh to the next epoch, so helpers plus
  target must be the whole new committee. Round-2 payloads are encrypted
  to their recipient and chunked in sender order. Each core stages the
  provider's blob (`<epoch dir>.staged`) before it sends its result, then
  installs, stores, loads, erases the old epoch and journals
  `signer.refresh_completed`, `signer.repair_completed` or
  `signer.repair_helped`. `resume_refresh` and `discard_staged_refresh`
  work as for FROST. `primes` hands out each run's fresh Paillier primes
  without blocking (`Ok(None)` while none is ready; the ceremony waits and
  every outbound sweep asks again); `oic-node` keeps a background pool that
  generates the next set ahead of time.
  The networked cggmp24 DKG is not offered (`UnsupportedCapability`).
- **Validator signing through signer cores.** cggmp24 sessions without a
  user now run between signer cores too, their rounds carried core-to-core
  on `mpc.sign` (`cggmp24_validator_session_over_private_ipc_signs_native_evm`).
- **Node runner.** `oic-node provision --chain evm` generates a cggmp24
  2-of-3 chain key instead of a dev single key and lists key committees for
  epochs 1 to 8; `oic-node refresh` and `oic-node repair --target N` run the
  ceremonies for either chain and enroll the new descriptor, together with
  every registered super wallet user's key descriptor at the new epoch.
  Neither opens the ceremony until every signer's transport sees every
  other signer (`<node>/converged-peers.bin`, see "Networked key
  generation" in `docs/signer-network.md`), so the 300-second deadline
  starts only once every link is up.
  If the budget passes or a core aborts, the error lists every signer's
  last state and last status error. `NotFound` after `running` means the
  core dropped the unfinished ceremony at its 300-second deadline.
  The running cores take that enrollment
  (`SignerCore::advance_material_enrollment`, over the core socket). It
  adds a key hash, so it widens: it applies at once under the development
  topology's zero expansion delay, or when the signer trust
  configuration's delay passes. `roots.bin` keeps it for restarts. A core that stopped after installing
  a cggmp24 share (raising the durable floor) but before publishing it
  resumes the staged share when it starts, instead of failing on the
  retired one. After a FROST refresh or repair the core reloads each
  registered user's key at the new epoch.
- **API.** With `Api::ceremonies` set (an `ipc::Client` implements
  `CeremonyRunner`), an active `POST /v1/recovery-ceremonies/proposals`
  proposal opens `recovery-<proposal_id>`: `rotation` and `recovery` refresh,
  `share_replacement` with `replaced` repairs. A participant change the
  cores cannot run, or a core's refusal, leaves the proposal `rejected`
  (a concurrent activation that finds the ceremony already open is not a
  refusal). A refresh opens at the key's next epoch; a repair at the
  current epoch for FROST and the next for cggmp24. Once the ceremony
  completes, `POST /v1/recovery-ceremonies/{id}/enrollment` proposes the
  next material enrollment with the new descriptor in place of the retired
  one; when the admin quorum signs it (it narrows unless members were added
  or the threshold lowered), the API records the new epoch, moves the
  key's wallets to it and builds later proposals on it. The signer cores
  sign at the new epoch once they take that admin-signed enrollment
  (`GET /v1/material-enrollment`, passed to each core's
  `advance_material_enrollment`); activation does not send it to them.
  Until then the key signs nothing: its old shares are gone. A recovery
  proposal records the key epoch it was computed from (`key_epoch`, set by
  the API) and is rejected at activation once the key has moved on; one
  stored before this field existed is rejected too. It also records the
  vaults with a wallet on the key (`vaults`), and activation, serialized
  with wallet enrollment, is rejected once that set changed. Each core records the result it derived per ceremony
  id (`ceremony_record_path`, under `<key_store>/ceremonies/`) before it
  reports it, so after the in-memory status is swept (deadline or restart)
  the core still answers `Complete` for that id while it holds that exact
  share set (descriptor and public key package hash), including one it
  installed with `resume_refresh`. An aborted ceremony's id is never
  answered with another ceremony's output at the same epoch. Super wallet
  users move with the network key whether or not they have a wallet yet:
  `POST /v1/users` and `GET /v1/users/{root}` return the user key at the
  network key's newest enrolled epoch.
- **Durable epoch floor.** Both providers take
  `with_epoch_floor(Arc<dyn KeyEpochFloor>)`; `FileKeyEpochFloor` keeps one
  file per key, and `oic-node` keeps it beside the ledger witness, outside
  the node directory. An install checks and raises the floor in one step
  under the file's lock (`KeyEpochFloor::raise_to`), so another instance
  raising it in between cannot let a lower epoch through. A cggmp24 instance with a floor re-shares only
  through the staged refresh: the unstaged committee-change path
  (`reshare_start`) would raise the floor before its user records are
  written, so it is refused there (`UnsupportedCapability`). A restored older share is refused
  (`a33_durable_floor_refuses_a_restored_old_share`,
  `durable_floor_refuses_a_restored_old_share`).
- **Removed members.** A dealer left out of the refreshed committee must
  call `erase_key`; destroying its backups is up to the operator.

Tests: `cargo test --release --locked -p oic-service-signer-core --test
ecdsa_ceremony -- --ignored` (three cores refresh 1 → 2 and repair a lost
member at epoch 3, signatures checked with `k256`), and
`evm_topology_refreshes_and_repairs_its_cggmp24_key_across_real_processes`
in `services/node-runner/tests/topology.rs` (ignored; topology CI job).

## What is still open

- **Review.** Specialist cryptography review of `frost-core` 2.2.0
  refresh/repairable, of this composition, and of the ceremony payload
  encryption (see `docs/signer-network.md`).
- **A stolen threshold.** Refresh does not help when `t` or more old shares
  were stolen: they still sign for the same key. RFC 0001 §7.4 key
  replacement and asset migration remain the only answer, and are not
  automated. A33's "migration required when threshold could remain
  compromised" is an operator decision, not code.
- **Durable epoch floor scope.** The floor is durable only where a
  `KeyEpochFloor` is configured (`oic-node` does; in-process callers must
  pass one). It lives beside the ledger witness, so restoring the witness
  directory together with the node directory still lowers it.
- **Residual copies.** A removed member's own copy of its old share, its
  backups and disk blocks are outside this code; erasing the stored file
  only unlinks it. The operator must destroy them.
- **Wiring limits.** The ceremony tests run in-process cores; the node
  runner tests run real processes. The local stack runs its co-resident
  signers in one process, so it has no ceremony runner (`ceremonies: None`).
  A participant set change other than dropping members (a reshare to new
  holders) is not run by signer cores.
- **Repair blame.** A bad contribution aborts the repair without naming the
  helper; retry with another helper set.
- **Per-user state.** Keys whose validators hold rotation addends, escrow
  shares, backup shares or held pending-rotation shares refuse refresh; move
  them with the committee change (`reshare_deal` / `reshare_receive`).
- **cggmp24 (EVM, Bitcoin) construction.** The reshare has no complaint
  round or dealer-set agreement and relies on departed validators erasing
  their shares; it awaits Naman's specialist review. Not audited; never use
  with real funds.
- **Partial completion across cores.** A refresh is not atomic across
  cores: a core erases its old epoch once it holds every result, while a
  peer that misses the last result aborts at the deadline (or crashes).
  Each core therefore stages its new share durably (`<epoch dir>.staged`,
  mode 0700/0600) before it sends its result. An abort keeps the staged
  share and keeps per-user deals frozen on that core; a restarted core
  re-freezes them when `with_ceremonies` finds a `.staged` directory.
  To recover:
  1. Find out where every member stands. Publishing and loading are two
     steps, so check both:
     - *moved*: its signer serves the new epoch (it reports `Complete`, or
       `Signer::loaded_key` returns the new descriptor). Its completion
       journal can fail after that, so `Aborted` alone does not mean it
       stayed behind.
     - *published, not loaded*: the new epoch directory exists under its key
       store but its signer still serves the old epoch (`Signer::load_key`
       failed, or it crashed in between). Treat it as not moved in step 2
       and resume it in step 3; it counts as moved for step 4, so never
       discard on any member while one is in this state.
     - *installed, not published* (cggmp24): only `<epoch dir>.staged`
       exists, but the member's durable epoch floor is already at the new
       epoch (`Cggmp24Secp256k1Provider::installed_epoch_floor`, or the
       floor file `<hex SHA-256 of key_id>.epoch` in its `FileKeyEpochFloor`
       directory, which `oic-node` keeps beside the ledger witness). Its old
       epoch no longer loads, so the staged copy is its only share. Treat it
       as moved in steps 3 and 4.
     - *staged*: only `<epoch dir>.staged` exists and the floor is below
       the new epoch.
  2. On each member whose signer has not loaded the new epoch, wait until its own ceremony is no
     longer `Running` (it aborts at the deadline; `resume_refresh` returns
     `Conflict` until then). After a restart, load the old epoch with
     `Signer::load_key` from its stored descriptor and share *before*
     calling `with_ceremonies`, as `oic-node` does: its startup scan keeps
     deals frozen for a published newer epoch only when it can read the
     loaded key.
  3. If any member moved, published, or installed without publishing, call
     `SignerCore::resume_refresh(key_id, epoch)` on every member whose signer
     has not loaded the new epoch (staged or published). It refuses (`UnsupportedCapability`) if per-user secret shares
     exist, publishes and loads the staged share, erases every older epoch
     and journals `signer.refresh_resumed`. If it fails after publishing,
     calling it again finishes from the published copy. If the provider
     refuses the share itself (for example a same-group epoch loaded since
     the refresh started, so it re-shared another epoch), the call moves it
     back to staged, so step 4 can still discard it. Tests:
     `a33_refused_resume_leaves_the_share_staged`,
     `a33_refresh_core_that_misses_the_last_result_resumes`.
  4. Only when every member has stopped and none moved, published, or
     installed without publishing (check every member before the first
     discard), call
     `SignerCore::discard_staged_refresh(key_id, epoch)` on each member to
     delete its staged share and lift its freeze. If it fails on the
     directory sync after deleting, call it again: it syncs and lifts the
     freeze for that epoch only. When the outcome is unknown, keep the
     staged share. A cggmp24 member that installed its stage (its durable
     floor is at the new epoch) but did not publish it refuses with
     `Conflict`: its old epoch no longer loads, so resume it instead.

  Still manual: nothing detects the split or runs these steps (`oic-node`
  has no command for them; `oic-node refresh` only opens a new ceremony). Not audited; never use with real funds.
- **Retirement after a failed resume.** If `resume_refresh` fails inside
  `Signer::load_key` after the provider took the share, a retry finishes the
  load, even if a per-user deal landed on the new epoch in between (the
  provider already holds that epoch, so the retry is an exact reload). If it
  loads the new epoch but then fails to erase the replaced
  epoch's stored copy or to journal, a retry returns `NotFound` (the signer
  serves the new epoch); remove the old epoch directory and record the step
  by hand.
- **Completion journal failure on a core that installed.** A core that
  installed the new epoch and erased the old one, then failed to journal
  `signer.refresh_completed`, reports `Aborted` and drops its queued
  result. Its published epoch directory is the evidence for step 1 above;
  a resumable completion state that resends the result is not built.
- **Repaired share against the enrolled group key.** The repaired target
  accepts the descriptor and public key package its helpers agree on and
  checks its rebuilt share against that package, but `KeygenCeremony`
  carries no group key, so nothing compares it with the enrolled key before
  the share is stored. Only helpers that all hold the same diverged key can
  cause it. Not built: refreshed epochs are not enrolled yet either, so
  there is no enrolled record to compare a repaired epoch with.
- **Refresh source after a restart.** The provider binds a pending refresh
  output to the epoch it re-shared and refuses to install it over another
  epoch. After a restart the freeze for a staged share does not know that
  source; `resume_refresh` checks only that the staged epoch is higher and
  keeps the group key.
- **Repaired target after a journal error.** If the target stores and
  loads its repaired share but the completion journal write fails, the
  ceremony aborts and its result to the helpers is dropped; the helpers
  time out without `signer.repair_helped`, and a new repair is refused
  because the target now holds the key. The share itself is fine. A
  resumable completion state is not built; record the helpers' side by hand.
- **Backend upgrade and signed rosters.** This change sets
  `supports_refresh` and `supports_recover_or_replace` in the FROST backend
  descriptor, which signed rosters embed. After upgrading, sign and activate
  a roster whose key committees carry the new descriptor, and open a signing
  session for an existing key on the upgraded signers before resuming
  intake; an old roster makes signing fail with `ScopeMismatch`. No roster
  migration tool is built.
