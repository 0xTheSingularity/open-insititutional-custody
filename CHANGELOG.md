# Changelog

User-facing changes per release. Unreleased work is on `main`.
Release artifacts, checksums, signatures, and provenance attestations are on
the [GitHub releases page](https://github.com/0xTheSingularity/open-insititutional-custody/releases).

## Unreleased

**One-time state ledger v2 is roll-forward only (0xTheSingularity/uvm#2135).**
`oic-one-time-state-ledger` now records a digest-bound nonce claim and the
signature its session completed with, so a restarted validator returns the
recorded signature instead of signing again. A generic `claim_native_nonce`
on a digest-bound slot is now refused, even for the same operation, so every
signer sharing the ledger is held to the bound candidate digest (D96). Those entries use the log format
`oic-one-time-state-log/v2`; every other entry keeps the v1 format and its
exact bytes, so an existing log opens unchanged. **An older binary refuses a
log that holds any v2 entry** with `RecoveryRequired`. Once a validator has
claimed a bound nonce, you cannot roll its binary back over that log; the
recovery path is to roll forward to this release or later. Do not restore an
older copy of the log instead: it would forget claims and signatures already
made.

**New `oic-cosign` modules for validator executor signing (release 0; not
audited; never use with real funds).**

* `executor` (uvm O01, #2131): after one EIP-712 signed order (D81), a
  three-of-four validator quorum signs the invocation proof, the EVM
  transaction and the Solana message with three dedicated threshold keys,
  with no user party. Verify with
  `cargo test --locked -p oic-cosign --test o01_disconnected`.
* `release0` (uvm O02, #2135): a validator signs an EVM transfer only for a
  finalized ETO reservation. `verify(bundle, cut)` checks the eight
  authorization records against a cut read from the validator's own
  finality source. `ExecutorValidator::open` claims the digest-bound nonce
  before any session. `advance` rechecks the sender, the authority and the
  grant every round, and `complete` records the signature in the
  validator's ledger, so a restart returns it. Verify with
  `cargo test --locked -p oic-cosign --test o02_release0`.
* `finalized` (uvm O05, #2148): the canonical `Binding` wire form the node
  sends the signer sidecar, the `CutVerifier` hook, committee admission and
  per-round rechecks of a fresh binding. Verify with
  `cargo test --locked -p oic-cosign --test o05_finalized_binding`.
* `finalized_executor` (uvm O05, D83): `SigningPolicy` selects
  `Validator3of4` (the default, executor key only) or `UserAssisted2of3`
  (the existing `CosignValidator`, which keeps the user-held recovery path).
  Verify with `cargo test --locked -p oic-cosign --test o05_executor`.
* `spot` (uvm O03.02, #2448): `SpotCosignValidator` checks a reserved spot
  action binding (order, mandate, profile, permitted action, exact candidate)
  before the inner validator opens a session, and rechecks it every round.
  Verify with `cargo test --locked -p oic-cosign --test o03_spot_binding`.

**Restricted Solana profiles for release 0 (not audited; 0xTheSingularity/uvm#2147).**
`oic_adapter_solana::restricted` adds offline verifiers for the native actions
of an order: a reserved durable nonce held to its reservation digest and to
rooted nonce evidence at the reservation's slot; an exact signer set with
named roles, privilege checks, and per-role signature verification; one
authorized associated token account creation with bounded rent; a CCTP v2
`receive_message` bound to the attested burn, the exact recipient account and
an independent SOL payer, with a zero destination caller by default (a pinned
relay is optional); one exact-input Raydium swap on a
CLMM (`swap_v2`), CPMM (`swap_base_input`) or AMM v4 (`SwapBaseInV2`) pool
against the signed floor with no unrequested unwrap; one exclusive
source lock per principal with a single payout or refund per claim; and the
classification of a failed durable-nonce attempt (nonce consumed, one fee,
zero fill). The profiles accept legacy and v0 messages and resolve lookup
tables from evidence. They are not reachable through `ChainAdapter` yet, and
the verifier build id is unchanged.

**Solana durable nonces (not audited).** A profile that lists
`durable-nonce` in `accepted_versions` builds and verifies transfers signed
against a durable nonce: the message starts with one `AdvanceNonceAccount` of
a static nonce account the wallet authorizes, and carries the value its
evidence (`durable_nonce_account`, `nonce_account:<base58>`) stores.
`verify_candidate` claims `SolanaDurableNonce`, so `oic-cosign` binds the
operation to `(nonce account, value)`. Such a message has no height expiry;
`prove_invalidation` answers `Unknown` for it, so its exposure is retained
until it lands. The Solana verifier build id changed
(`...-durable-nonce-v3`), so golden vector hashes changed.

**Super wallet co-sign engine, `oic-cosign` (ETO R9; not audited).** A
validator co-signs for a super wallet user key only for a finalized ETO
reservation. `CosignValidator::open` reads the reservation through its own
`ReservationSource`, refuses it until its ETO height is durable or once
ETO's head reaches its expiry (checked again before every message, so a
session opened in time releases no share after expiry), and runs
`check_candidate`: the pinned adapter decodes the candidate and every
reserved field (wallet, operation family, chain, asset, recipient, amount,
fee ceiling, nonce slot) must match, and the
payload and slot come from the native bytes, never from the requester. Only
then does it claim `(nonce slot, operation)` in its one-time ledger and
start the FROST or cggmp24 user session. A different operation at a claimed
slot is refused; a fee bump of the same operation is signed. Every refusal
is a typed `CosignAbort`. `CosignDriver::sign` runs the user side, picks `t`
validators and retries with another subset when one refuses or fails; a
failed attempt aborts the sessions it opened through the new
`CryptoProvider::abort_session`, and the nonce claims stay spent. The
`frost-ed25519` and `cggmp24` features add the user-side adapters; the crate
links no async runtime, `oic-signer` or `oic-replicated-authority`.

**Fee replacement through the API (RFC 0001 §9.4; not audited).**
`POST /v1/intents/{id}/replacement` builds a higher-fee revision of a signed
intent's candidate (EVM: same sender, nonce and transfer; Bitcoin: the same
inputs) from fresh evidence; on Bitcoin the evidence includes the stuck
transaction's inputs even while its mempool spend hides them from the UTXO
listing. The replacement starts without approvals and passes policy again
at submit: exact-candidate intents need fresh exact grants (a policy
co-signer is asked again), bounded intents take the same template grant
again. The earlier signed candidate stays in the record's `superseded`
list and stays watched, and the operation is charged once until the chain
includes one candidate. A replacement whose evidence went stale is rebuilt
at the next revision on the next call. Cancel after a signature is a
recorded request (`ISSUANCE_UNCERTAIN`), never a guarantee; it moves the
record to `cancelled`, so a replacement being submitted at that moment is
not signed.

**Same-nonce EVM cancellation (RFC 0001 §12.2; not audited).**
`POST /v1/intents/{id}/cancellation` records a cancel request and builds the
next revision as a 0-value, data-free self-transfer at the signed nonce with
both fees raised at least 10%. Adapters decode it as
`DecodedOperation::Cancellation` and verify it only against the new
`AuthorizationTarget::Cancellation`; the policy kernel, signers and the
approval client accept only exact grants for it, and the approval display
shows `operation_kind: cancellation` with a warning. Submit sends it with
`Broadcaster::submit_cancellation`. When the chain finalizes it the family
settles as `DEFINITIVELY_INVALIDATED`, the transfer's asset reservation is
released and only the fee is charged; if the transfer lands first it settles
as usual. On Bitcoin the cancellation is a BIP-125 replacement over the
transfer's exact inputs with one output paying the wallet's own script, at a
higher fee and fee rate (`BitcoinAdapter::build_cancellation`); the Bitcoin
verifier build id changed (`...-cancel-v2`). Other chains and the Arbitrum
fee model answer `UNSUPPORTED_CAPABILITY`. The EVM verifier build id changed
(`...-allowances-cancel-v4`), so golden vector hashes changed.

**Cosmos exit transactions (`oic-adapter-cosmos`, module `exit`; not
audited).** `ExitGrant` builds the pre-signed exit of a super wallet: an
authz `MsgGrant` of `MsgSend` to the user's exit address with no
`timeout_height`, plus a fee float to that address. `ExitSweep` builds the
`MsgExec` sweep that the exit key signs. The adapter's `ChainAdapter` path
still refuses every authz message (A27).

**cggmp24 share refresh and repair (secp256k1).** `refresh_deal`,
`refresh_start`, `install_refresh`, `resume_refresh` and `abort_refresh` on
`Cggmp24Secp256k1Provider` re-share `X_net` and every per-user ECDSA addend
at a higher key epoch onto the same committee or a subset, with new aux
info: the key and addresses stay, old shares stop combining, the output is
staged and user changes are frozen until it is installed, and an older
epoch is refused afterwards. Repair is a refresh that includes a
replacement instance. The backend descriptor now sets `supports_refresh`
and `supports_recover_or_replace`, so sign a roster with it after
upgrading. cggmp24 has no built-in refresh; this construction is the
repository's own and awaits Naman's specialist review
(`docs/share-refresh-and-repair.md`). Not audited; never use with real
funds.

**Broadcaster adopts a released fee bump after a crash.**
`Broadcaster::register_possibly_issued` on a family that already has a
record now adopts another candidate the authority released (for example a
Bitcoin fee bump whose issuance stopped before `submit` recorded it)
without broadcasting it: the higher revision becomes current, the original
stays watched, and calling it again changes nothing. A candidate the
authority never released is `NotFound` (it was `Conflict`). Not audited;
never use with real funds.

**Bitcoin fee bump (BIP-125).** `BitcoinAdapter::build_fee_replacement`
replaces a stuck P2WPKH or P2TR payment with a higher-fee version over exactly the
same inputs. The authority releases it beside the original
(`ExposureClaimMode::MutuallyExclusiveInputSet`, charged once) and refuses
the same operation over a different input set while a sibling may be
issued. `BitcoinRpcClient::fee_bump_evidence` reads the replaced inputs
that Esplora hides because its mempool spends them. Reservations store the
pre-upgrade `Additive` mode, so an older binary still opens the authority
snapshot. Not audited; never use with real funds.

**Compatibility break.** The authorization envelope moved to
`OIC/AUTHORIZATION/v2`: it now commits to the enrolled asset, wallet, vault,
and key descriptor by hash, and signers verify those commitments (see
`docs/designs/signing-material-commitment.md`). This fails closed with no
transition window: post-change software refuses v1 envelopes and v0.1.4 and
earlier refuse v2. Do not mix v0.1.4 components with later ones; a local
stack rebuilt from one checkout stays consistent. Golden vectors were
regenerated for v2.

**Signers require an admin-signed material enrollment.** The asset, wallet,
vault, and key descriptor hashes a signer accepts now come from a
`MaterialEnrollment` manifest that the administrative quorum signs. A signer
with no enrollment, or one without the quorum, refuses to sign. Local-stack
installs provisioned before this change (schema 1) must be deleted and
bootstrapped again; `start.sh` says so.

`oic-node provision` also persists an admin-signed enrollment of its generated
key descriptor in each signer's `roots.bin`. Existing node-runner directories
must be provisioned again; roots without the enrollment are refused on load.

The enrollment also lists the current version of each destination, so a
newer enrollment that leaves out an old version stops signers from paying
it. Each signer keeps the highest enrollment epoch and halt sequence it has
reached as floors in its one-time-state ledger: an older enrollment, or a
deleted or restored halt file, is refused with `RecoveryRequired`.

- Sui on a public network (not audited; never use with real funds):
  `oic_service_chain_rpc::sui::SuiRpcClient` reads evidence from, submits
  to and finds deposits through the Sui GraphQL RPC, for the addresses
  passed to `watch`. Mainnet is refused unless `mainnet_enabled` is on. A
  FROST 2-of-3 wallet funded by the devnet faucet pays a fresh account to
  `FinalizedSuccess` and reconciles in `tests/sui_devnet.rs`, which the
  "Public testnets (live)" CI job runs.
- Aptos on a public network (not audited; never use with real funds):
  `oic_service_chain_rpc::aptos::AptosRpcClient` reads evidence from and
  submits to an Aptos fullnode's REST API, and finds deposits through the
  indexer GraphQL API for the addresses passed to `watch`. Mainnet (chain id
  1) is refused unless `mainnet_enabled` is on. A FROST 2-of-3 wallet funded
  by the devnet faucet pays a fresh account to `FinalizedSuccess` and
  reconciles in `tests/aptos_devnet.rs`, which the "Public testnets (live)"
  CI job runs. `IndexedBlock` now derives `Clone` and `Debug`.
- Bitcoin Taproot (not audited; never use with real funds): a threshold
  BIP340 backend, `oic-crypto-provider-frost-secp256k1-tr`
  (`FrostTaprootProvider`, over `frost-secp256k1-tr` 2.2.0) on its own
  network key, with the super wallet user share (`X_u` with even-Y handling
  and the BIP341 key-path tweak); `oic-adapter-bitcoin` adds `rawtr()` P2TR
  wallets (bech32m `tb1p`/`bc1p`, BIP341 `SIGHASH_DEFAULT`, 64-byte
  witnesses, `max_vsize_taproot`, RBF) beside P2WPKH, and
  `network::chain_profile` for signet, testnet4, regtest and mainnet, which
  is refused unless `mainnet_enabled` is on. The FROST Ed25519 provider's
  source moved to `crates/crypto-provider-frost/src`, shared by both
  backends; its public API is unchanged. Bitcoin's verifier build id
  changed, so the `native-bitcoin` golden vector was regenerated.
- Super wallet user share on threshold ECDSA (cggmp24; not audited; never
  use with real funds): `Cggmp24Secp256k1Provider` implements
  `start_user_signing_session` for EVM and Bitcoin P2WPKH, with user
  registration, per-user aux generation, rotation and a committee reshare
  that keeps every address; the user side is `Cggmp24UserSigner`, which
  needs an identity key (`set_identity_key`) that validators pin like a
  peer's, so a bad partial from the user is named too. It also implements
  `user_address_key`. `oic_adapter_bitcoin::exit` builds the pre-signed 24 h
  nLockTime exit sweep. The acceptance tests (about 40 minutes) are
  `#[ignore]`d in the default run and run in the new CI job "ECDSA
  user-share acceptance". See
  `docs/super-wallet-ecdsa-user-share.md`.
- ECDSA super wallet user keys (cggmp24; not audited; never use with real
  funds): call `Cggmp24Secp256k1Provider::with_user_state(path, key,
  high_water)` to seal each validator's per-user state at rest; a restored
  older copy is refused with `RecoveryRequired`. The coordinator signs
  ECDSA user keys with `Cggmp24Secp256k1UserDriver` and
  `Cggmp24UserSignerEndpoint` (the user plus exactly `t` validators).
  Networked cores open them with the new `SessionControl::OpenUserRelay`,
  and the coordinator relays the user's messages with `UserRelay` and
  `SessionResult::ToUser`; signer-core refuses an ECDSA user key through
  any other open. The "ECDSA user-share acceptance" CI job also runs the
  networked test.
- Signer network: a local emergency halt is signed by an administrator of
  the signer's own trust domain, not a separate operator key; `operator.pub`
  is gone. `oic-node halt --base <topology> --node N [--unhalt]` issues one
  and keeps a per-signer floor in `<topology>/halt-floors/`; signers now
  require `oic-node run --halt-floor <file>` and refuse to start below it.
  Existing node-runner directories must be provisioned again.
- Replicated authority (D2): each replica keeps verified, attributable
  evidence of replica equivocation (`ConflictingNotarize`,
  `ConflictingFinalize`, `NullifyFinalize`) in a durable journal and
  publishes it on `Running::equivocations`. The witness export carries it in
  `ExportArtifacts::equivocations`, and `verify_export` names the faulty
  replicas in `Reconstruction::equivocating_replicas`.
- Signer network: the D1 authority publishes its signed checkpoints to the
  witness (`witness::publish_checkpoints`), and the reference topology now
  has six nodes: `node-5` is a witness. `oic-node provision` takes six
  `--address` values and writes `<topology>/witness-retained/`; the
  authority requires `run --witness-checkpoint <file>` and refuses to open a
  store older than the witness's retained checkpoint; the witness requires
  `run --retained <dir>`. Existing node-runner directories must be
  provisioned again. `WitnessTrust::operations` is now optional.
- Signer network: networked key generation. Signer-core runs the
  FROST-Ed25519 DKG on `mpc.ceremony` (channel 21) with signed
  `CeremonyOpen`, round-1, encrypted round-2 and
  `CeremonyResult{KeyDescriptor}` messages, each sent to one named
  participant (`SignerCore::with_ceremonies`, `open_ceremony`,
  `deliver_ceremony`, `ceremony_status`, also over `ipc::Client`). The
  bridge relays channel 21. `Outbound` gained a `channel` field.
  `FrostEd25519Provider::dkg_abort` drops an in-progress DKG.
  The dealing encryption is this repository's own construction and needs
  specialist cryptography review by Naman.
- Signer network: `oic-node provision` no longer generates the chain key.
  Run `oic-node ceremony --base <topology>` once the topology converges: the
  running signers generate it over `mpc.ceremony` and the development admins
  enroll it at material-enrollment epoch 2. Signer directories now hold the
  key under `keys/` instead of `descriptor.bin` and `share.sealed`; existing
  node-runner directories must be provisioned again.
- Solana: a source token account with a delegate, or with a close
  authority other than its owner, is refused.
- Signer network: each channel has its own transport queues, so a peer
  flooding one channel cannot crowd out `Hello` or `authority.rpc` replies.
- Console: the transfer view states how many approvals the policy
  requires, lifecycle states use the RFC 004 labels, safe actions, and
  colours, and the setup checklist no longer reports unverified steps as
  complete.

- Authorization-state hardening: pre-freeze-epoch snapshots migrate on load,
  releases are refused across a freeze-epoch change, and stale v1 reservations
  recover by abort only.
- Signers verify what the D1 authority charged; the replicated authority
  rejects proposals for unregistered intent bodies.
- Local-stack and approval-client errors now state the fix: an unprovisioned
  state directory names the bootstrap recovery path, and stale-evidence
  refusals say to create a new intent inside the evidence window.
- `scripts/local-stack/bootstrap.sh` and `approve.sh` use
  `OIC_LOCAL_APPROVAL_PASSPHRASE` from the environment when set, so approval
  can run without typing inside the evidence window.
- Policy rules can be limited to vault tiers (`vault_tiers`) and carry rolling
  native-fee budgets (`rolling_native_fee_limits`); the kernel, authority,
  signers, and replicated authority enforce them. Empty fields leave existing
  policy hashes unchanged.
- Delayed privilege expansion: a policy with `privilege_expansion_delay_seconds`
  makes the authority schedule widening policies (`Authority::propose_policy`,
  `activate_scheduled_policy`) while narrowing ones activate at once; with a
  delay set, `set_policy` refuses widening bundles.
- API: vaults, wallet enrollment, destination, policy, and recovery-ceremony
  proposals with before/after diffs and admin-quorum approval, vault freeze
  and unfreeze, global halt, journal corrections, and pushed signed webhooks
  (`openapi.json`). New scopes: `broadcast`, `administer`, `audit`,
  `reconcile`, `recover`. `POST /v1/operations/{id}/refresh` now needs
  `broadcast`; `submit` credentials still qualify.
- Dependencies: the lockfile moves `curve25519-dalek` 5.0.0 to 5.1.0
  (RUSTSEC-2026-0620) and `crypto-bigint` 0.7.5 to 0.7.11 with
  `elliptic-curve` 0.14.3 (RUSTSEC-2026-0387). `oic-webauthn` moves to
  `p256` 0.14, so it no longer links `crypto-bigint` 0.5.5. No advisory is
  ignored. Still affected: `curve25519-dalek` 4.1.3, which every
  `frost-ed25519` release (3.0.0 included) pins and `ed25519-dalek` 2.2 uses,
  and `crypto-bigint` 0.5.5 under `k256`/`p256` 0.13, which cggmp24 0.7.0
  needs through `generic-ec-curves` 0.3. In 4.1.3 the AVX-512 IFMA backend
  that RUSTSEC-2026-0620 concerns compiles only with a nightly compiler, and
  OIC builds with stable 1.95.0. No crate in the set that ETO links
  (`oic-domain-types`, `oic-canonical-encoding`, `oic-crypto-provider`,
  `oic-crypto-provider-frost-ed25519`, `oic-one-time-state-ledger`,
  `oic-webauthn`) reaches `crypto-bigint` 0.5.5 now.
- Super wallet: a network key with a registered user no longer signs alone.
  The cggmp24 provider refuses `start_signing_session` (`ScopeMismatch`) for
  a key with a user registered on that instance, and the `Signer` refuses an
  envelope for a network key whose user key it has loaded, for every
  backend. A signature under `X_net` is one under `X_u` on a digest that the
  user computes (ECDSA findings section 5.2). **Network-owned funds need a
  separate DKG key.** The guard stops misrouted honest software, not `t`
  validators that collude.
- Super wallet: `oic_crypto_provider_frost_ed25519::user_share::point_from_bytes`
  is public. It is the Ed25519 point check for user points: 32 bytes, a
  canonical encoding, not the identity, and in the prime-order subgroup.
- Super wallet: new crate `oic-user-share` with the user's secp256k1 share
  (`a_u` and `A_u`, for EVM and Bitcoin P2WPKH) and its registration, a
  Schnorr proof of knowledge `c || s` under `SW/pok/secp256k1/v1` that is
  bound to the root id. It needs no signing backend, so a verifier outside
  OIC can link it without cggmp24. `tests/vectors/secp256k1_registration.json`
  pins 17 registration verdicts, and `reference.py` checks them
  independently. Not audited.
- Super wallet: `oic_user_share::eip191` checks an EVM wallet's
  `personal_sign` signature (`verify_personal_sign`): `v` must be 27 or 28
  and `s` must be low (EIP-2), so a signature has one accepted encoding.
  `share_secret_from_evm_wallet` is the wallet share source for an EVM
  wallet, and `evm_root_id` gives its root id. Smart-contract wallets
  (ERC-1271, ERC-6492) are not covered. `tests/vectors/eip191.json` pins 19
  signature verdicts, and `reference.py` checks them independently. Not
  audited.
- Super wallet: `oic_user_share::exit::derive_exit_key` derives an exit key
  for the `evm`, `bitcoin` and `solana` families from the share secret `s`:
  HKDF-SHA256 with `s`, the root id as salt and `singularity/exit/v1/`
  followed by the family as info. Delegates and network key shares never
  carry `s`. `tests/vectors/exit_keys.json` pins 9 keys, and `reference.py`
  checks them independently. Not audited.
- Super wallet (cggmp24): the provider now takes the user share, the
  public tweak and the registration proof from `oic_user_share::secp256k1`.
  **This changes every ECDSA user key from the earlier unreleased format:**
  the curve id is `secp256k1` for both schemes (it was
  `secp256k1/keccak256` and `secp256k1/sha256d`), so a user has one share
  and one point, and the proof is 64 bytes `c || s` under
  `SW/pok/secp256k1/v1` (it was 65 bytes `R || s`). ETO's registration
  checks pin this format. Not audited.
- **Security fix, secp256k1 super wallet keys.** The public tweak is now
  `tau_u = H_c("SW/tweak/v2" || "secp256k1" || root_id || A_u)`, with the
  `A_u` of the first registration. With the earlier tweak (root id only), a
  user who held one co-signed ECDSA signature could register a second
  wallet whose key accepted that signature on a digest of the user's
  choice, which on EVM is one transaction with no validator
  (`docs/super-wallet-ecdsa-findings.md` section 5).
  `oic_user_share::secp256k1::public_tweak` and the provider's
  `public_tweak_point` take the registered point, and
  `tests/vectors/secp256k1_account_keys.json` has new values. Every
  secp256k1 `X_u` changes. Ed25519 keys do not change.
- Super wallet: `oic_user_share::secp256k1::account_key` gives a user's
  secp256k1 key `X_u = A_u + X_net + tau_u*G` from public points, and
  `oic_user_share::address` gives its EVM address and Bitcoin P2WPKH
  program. `tests/vectors/secp256k1_account_keys.json` pins 4 accounts.
  Not audited.

## v0.1.3 — 2026-10-22

- Hardened the release supply chain after independent review findings.
- Mirrored `docs/` and `openwiki/` into the GitHub wiki.

## v0.1.2 — 2026-10-22

- Added the `custody-check` GitHub Action and release build provenance
  ([SLSA](https://slsa.dev) attestations on tarballs and the `oic` binary).
- Added `oic demo --check`: a CI mode with its own regression exit code.
- Versioned only the `oic` CLI, not the workspace.

## v0.1.1 — 2026-10-22

- Added a GitHub Codespaces one-click devcontainer for `oic demo`.
- Built the Intel macOS release target on a macos-14 runner.
- Security posture: installer verifies SHA-256 fail-closed and the cosign
  signature when cosign is installed.

## v0.1.0 — 2026-10-21

- First tagged release: `oic demo` runs the full custody flow end-to-end
  against local simulators — an EVM single-key transfer, a Solana FROST
  2-of-3 transfer, a blocked theft, and a signed audit log.
