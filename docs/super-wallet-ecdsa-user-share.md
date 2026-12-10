# Super wallet user share (threshold ECDSA, cggmp24)

> **Not audited; never use with real funds.** The ad-hoc additive key
> shares, the per-user aux info, the rotation deals, the committee reshare
> and the exit sweep are new usage of cggmp24 0.7.0, outside the CGGMP24
> paper's analysis. Naman is the specialist cryptography reviewer. This
> label stays until his review of this code and of the exact cggmp24
> release is done.

## What it is

This is the ECDSA version of [the FROST user share](super-wallet-user-share.md).
It covers both secp256k1 schemes in
`crates/crypto-provider-cggmp24-secp256k1`:

- EVM: `EcdsaSecp256k1Keccak256Prehashed`.
- Bitcoin segwit v0: `EcdsaSecp256k1Sha256dPrehashed`, P2WPKH with the
  BIP-143 sighash. Taproot (P2TR) is not in this backend: it runs on the
  separate BIP340 network key in `crates/crypto-provider-frost-secp256k1-tr`
  (see [the FROST user share, BIP340](super-wallet-user-share.md#bip340-bitcoin-taproot)).

A user's key for one scheme is

```text
X_u = A_u + X_net + tau_u*G
```

- `a_u` is held only by the user.
- `x_net` is shared t-of-n by the validators. Each scheme has its own
  network key.
- `tau_u` is public: a hash of the root id and of the `A_u` of the first
  registration (`SW/tweak/v2`, findings section 5).

The user plus exactly `t` validators sign. The validators alone cannot
sign, and neither can the user alone. Once a user is registered under a
network key, the validators do not sign under the network key alone either
(findings section 5.2), so network-owned funds need a separate key. The design follows
[the findings](super-wallet-ecdsa-findings.md).

## How to use it

The calls run end to end in
[`tests/user_share.rs`](../crates/crypto-provider-cggmp24-secp256k1/tests/user_share.rs)
(2-of-3) and
[`tests/user_share_ac.rs`](../crates/crypto-provider-cggmp24-secp256k1/tests/user_share_ac.rs)
(5-of-7 reshared to 5-of-9).

1. **Network key, once per scheme.** Create one
   `Cggmp24Secp256k1Provider::for_scheme(scheme, ..)` per validator and per
   scheme, then run the key ceremony (`dkg_start`/`dkg_receive`, or
   `run_dkg` in process).
2. **Share secret.** Use `ShareSecret` from `oic-crypto-provider`: the
   wallet signs `M(W)` twice, or a passkey gives a PRF output. Then compute
   `root_id = RootId::from_canonical_address(address)` and
   `key = UserShareKey::derive(scheme, &root_id, &secret)`. The same secret
   always gives the same key, and so the same address. The share, the
   public tweak and the registration proof come from `oic-user-share`
   (`oic_user_share::secp256k1`), which links no signing backend. Their
   curve id is `secp256k1` for both schemes, so the two schemes use one
   share `a_u` and one point `A_u`. Each scheme has its own network key, so
   `X_u` still differs between the schemes.
3. **Registration.** Send `key.register(&root_id, rng)` to every
   validator's `register_user(&net_key_id, &registration)`. A Schnorr proof
   of knowledge refuses rogue points. Every validator returns the same
   public `UserKeyView`. `address_key` is `X_u`: for EVM, the address is the
   last 20 bytes of Keccak-256 of its uncompressed form; for Bitcoin,
   `BitcoinAdapter::derive_address` gives the P2WPKH script. A signer gets
   the same key from `CryptoProvider::user_address_key` and builds the user
   key descriptor with `oic_crypto_provider::user_key_descriptor`.
4. **Identity keys and per-user aux info.** Build
   `Cggmp24UserSigner::new(key, view, rng)` and give it an Ed25519 identity
   key with `set_identity_key(seed)`. Every committee validator pins it with
   `set_peer_identity(sw-user:<root hex>, user.identity_public_key())`, and
   the user pins each validator's roster identity key with its own
   `set_peer_identity`. As in validator-only sessions (gap 0001-15), every
   round message and partial signature is signed with these keys, so a bad
   partial is named. Then the user
   and every committee validator run one aux generation with
   their own pregenerated primes: `aux_start`/`aux_receive` on the user,
   `user_aux_start`/`user_aux_receive` on each validator, or `run_user_aux`
   in process. The party set is the user followed by the committee
   (`UserKeyView::aux_parties`). Rerun it after every committee change.
5. **Each payload.**
   1. Each of exactly `t` validators calls
      `start_user_signing_session(session, net_key_id, payload, participants, &UserParty::new(user_key, slot, operation), ledger, generation)`.
   2. The user calls `start_session(session, payload, participants, slot, operation)`.
      `participants` holds the user party and the `t` validators, in the
      same order on every party.
   3. Route the messages like validator-only cggmp24 messages (protocol
      version `cggmp24-secp256k1-user/1`). Each party returns its partial
      signature.
   4. `aggregate` on a validator or on the user returns 65 bytes
      `r || s || recid` with low `s`, checked with `k256` under `X_u`.
      A partial signature that does not match its sender's signed round-3
      values fails with `MisbehavingParticipant`, and `culprits` names
      exactly that sender: a validator or the user party.

   Before releasing its partial signature, each party claims
   `(slot, operation)` in its own ledger. The rules are the same as for
   FROST:
   - A fee bump (same operation, new bytes, same nonce) is accepted.
   - The same operation at a second nonce is refused.
   - A different operation at a claimed nonce is refused.

   For Bitcoin, the slot of each input is its outpoint:
   `utxo_party(key, network, &txid, vout, operation)` builds it with
   `NativeNonceSlot::from_resources`, the same slot a signer derives from
   the Bitcoin adapter's `BitcoinUtxo` claim.
6. **Rotation from W to W2.** Call `old.rotation_deal(&new, &view, rng)`.
   Every validator calls `accept_user_deal(net, &deal.public, &deal.shares[me])`.
   The user then calls `signer.rotated(new, view, rng)`, which keeps its aux
   info. `tau_u` stays the same, the validators absorb `d = a_old - a_new`,
   and `X_u` is byte-identical.
7. **Committee change.** This is the Feldman-checked resharing from
   findings §4.
   1. At least `t` old validators each call
      `reshare_deal(net, dealers, new_committee, t')`.
   2. Each new member calls
      `reshare_start(ceremony, &old_public, &deals, primes)` and then
      `dkg_receive` for the new committee's aux messages (`run_reshare`
      does all of this in process).
   3. Every old instance calls `erase_key(net)`.
   4. The user fetches the new view and runs a new aux generation.

   `X_net`, every `X_u`, and every rotation offset carry over.
8. **Bitcoin exit.** This is a pre-signed nLockTime sweep that keeps
   P2WPKH.
   1. Call `oic_adapter_bitcoin::exit::ExitSweep::build(X_u, utxos, exit_script, fee, exit_lock_time(now, DEFAULT_EXIT_DELAY_SECONDS))`.
   2. Sign `digests()` with the user and `t` validators. Each input uses
      `exit_utxo_party(..)`, whose slot account is prefixed with `exit:`,
      so pre-signing the exit does not block ordinary spends.
   3. Call `assemble(..)`. The user keeps the signed bytes.

   The default delay is 24 h.

## Acceptance criteria

| AC | Test | Command |
|---|---|---|
| AC1 (ECDSA): the same share secret gives identical EVM and P2WPKH addresses every time | `ac01_same_share_secret_gives_identical_evm_and_p2wpkh_addresses` | `--test user_share_ac` |
| AC28 EVM: user plus 5-of-7 sign an EIP-155 transaction; the signature has low s and recovers to the super wallet address (`k256` and `alloy`) | `ac28_user_plus_5_of_7_sign_an_eip155_transaction_recovering_to_the_super_wallet_address` | `--test user_share_ac` |
| AC28 Bitcoin: a P2WPKH spend built by the Bitcoin adapter passes libbitcoinconsensus | `ac28_user_plus_5_of_7_sign_a_p2wpkh_spend_that_passes_script_verification` | `--test user_share_ac` |
| AC6/AC26 (ECDSA): reshare to 5-of-9 keeps the addresses, reshares rotation offsets, and the old shares no longer sign | `ac06_ac26_reshare_to_5_of_9_keeps_addresses_reshares_offsets_and_retires_old_shares` | `--test user_share_ac` |
| AC7 (ECDSA): after rotation, the old user share plus the quorum cannot sign | `ac07_old_user_share_plus_quorum_cannot_sign_after_rotation` | `--test user_share_ac` |
| Ruling 1: validators alone produce no valid witness (each refuses the validator-only session on the network key) | `validators_alone_cannot_produce_a_valid_p2wpkh_witness` | `--test user_share_ac` |
| Ruling 2: rotation keeps `X_u` and the P2WPKH address byte-identical | `rotation_keeps_x_u_and_the_p2wpkh_address_byte_identical` | `--test user_share_ac` |
| Exit sweep: final only after the 24 h lock time, script-valid | `exit_sweep_is_valid_only_after_the_24h_lock_time` | `--test user_share_ac` |
| AC20 (ECDSA): validators' per-user state survives a restart sealed at rest; a restored older copy is refused | `ac20_ecdsa_per_user_state_survives_a_restart_sealed_at_rest`, `ac20_ecdsa_restored_older_user_state_is_refused` | `--test user_share` |
| AC26 (ECDSA): a committee change reshares into sealed state that survives a restart | `ac26_ecdsa_committee_change_reshares_into_sealed_state_that_survives_a_restart` | `--test user_share` |
| AC28 (ECDSA) through the coordinator: user plus 2-of-3 sign an ERC-20 transfer from the user's EVM address | `ac28_coordinator_signs_an_evm_transfer_from_the_user_address_with_two_of_three` | coordinator `--test user_share_ecdsa` |
| AC5 (ECDSA): no path signs without the user side (coordinator, signer, user-side refusal) | `ac05_coordinator_refuses_an_ecdsa_user_key_job_without_the_user_party`, `ac05_signer_refuses_a_reserved_ecdsa_user_key_envelope_without_the_user_party`, `ac05_ecdsa_job_the_user_side_refuses_aborts_before_issuance` | coordinator `--test user_share_ecdsa` |
| AC20 (ECDSA) through the coordinator: a restart keeps per-user state and slot claims; restored ledgers and per-user state are refused | `ac20_ecdsa_restart_keeps_user_state_and_slot_claims_and_refuses_snapshot_rollback` | coordinator `--test user_share_ecdsa` |
| AC4/AC28 (ECDSA, networked) and AC5 (signer-core): user plus 2 of 3 signer-core processes sign for the user's EVM address; `Open` and FROST `OpenUser` are refused for the user key | `ac04_ecdsa_user_plus_two_signer_core_processes_sign_for_the_user_evm_address` | signer-net `--test network -- --ignored ac04_ecdsa` |

The AC tests are `#[ignore]`d in the default test run, because they take
about 40 minutes on a 2-core orb (2239 s measured in a dev build; a
release build is not much faster, since the workspace already optimizes
the bignum and cggmp24 crates in dev). The CI job "ECDSA user-share
acceptance" in `.github/workflows/rust.yml` runs them:
`cargo test --release --locked -p oic-crypto-provider-cggmp24-secp256k1 --test user_share_ac -- --ignored --test-threads 2`.

The coordinator tests run with
`cargo test --locked -p oic-service-coordinator --test user_share_ecdsa`
(about 2 minutes on a 2-core orb, most of it the one key generation and
aux run per binary). The networked test is `#[ignore]`d and runs in the same
CI job:
`cargo test --release --locked -p oic-service-signer-net --test network -- --ignored ac04_ecdsa`.

The other requirements are covered in `--test user_share`:

- User plus any `t` validators sign:
  `user_plus_any_two_of_three_validators_sign_for_the_user_address`.
- Neither side signs alone: `validators_alone_cannot_sign_for_the_user`
  and `user_alone_cannot_sign`.
- A network key with a registered user refuses a validator-only session:
  `a_network_key_with_registered_users_refuses_a_validator_only_session`.
- Rogue-key registration is refused:
  `registration_refuses_rogue_points_and_foreign_proofs`.
- Nonce and operation rules, each shown on each side:
  `fee_bump_of_the_same_operation_at_the_same_nonce_is_accepted_on_both_sides`,
  `the_same_operation_at_a_second_nonce_is_refused_on_both_sides`, and
  `a_different_operation_at_a_claimed_nonce_is_refused_on_both_sides`.
- A separate network key and user share per scheme:
  `each_scheme_has_its_own_network_key_and_user_share`.
- Identifiable abort in user sessions: a bad partial from the user or from
  a validator is named exactly, at a validator and at the user, and by an
  auditor with the signed transcript:
  `a_bad_partial_signature_in_a_user_session_names_exactly_its_sender`.

Rotation deals with a wrong share, a changed commitment, or an
authorization by the wrong share are refused:
`rotation_deal_tampering_is_refused`.

### What the tests check, and what they do not

- **Script verification.** It uses libbitcoinconsensus from Bitcoin Core
  26.0 (crate `bitcoinconsensus` 0.106.0+26.0) with all pre-taproot flags.
- **The exit delay is not a script rule.** `nLockTime` is enforced by
  transaction finality (`IsFinalTx` with BIP-113 median time past), not by
  the script interpreter. The sweep's witness passes script verification at
  any time. The test checks finality separately, with the `bitcoin` crate's
  `is_absolute_timelock_satisfied` at `lock - 1` and `lock + 1`. A node
  enforces it in mempool and block validation.
- **"Old shares no longer sign" rests on erasure.** After a reshare, the
  old instances' sessions are refused because they ran `erase_key`. The old
  shares still interpolate to `x_net`, so a departed validator that kept a
  sealed copy could still sign with `t - 1` other such validators and the
  user. Nothing cryptographic forces the erasure. This is the same as for
  FROST and as stated in ETO's draft.
- **The reshare test covers only the Bitcoin key.** The EVM network key
  uses the same code, but it was not reshared in a test, to keep the run
  time down.
- **Validator primes are reused.** In the tests, each validator uses the
  same Paillier primes for its network key and for every per-user aux run.
  That works, but whether it is safe is open (findings §2). The API takes
  primes per run, so production can pass fresh ones.

## Per-user validator state at rest

How to keep a validator's per-user state across restarts: build the
provider, then call
`Cggmp24Secp256k1Provider::with_user_state(path, at_rest_key, high_water)`
before any per-user call. Keep `high_water` (for example
`oic_one_time_state_ledger::FileHighWater`) on storage apart from `path`.

- **What is sealed.** Each user's view, this validator's addend share, the
  retired user points and the completed per-user aux info, in one file
  sealed with `oic-at-rest` (format `oic-cggmp24-secp256k1-user-state/v1`,
  the same layout and fencing as FROST's v2 format). Every registration,
  accepted rotation deal, completed aux run, committee change and
  `erase_key` writes the file (fsynced, renamed into place) before it
  returns, and raises the mark.
- **What is refused.** A file below the mark, or a missing file while the
  mark is above zero (a restored older copy or a deleted file), a wrong
  key, and a file for another participant or scheme. An older copy would
  make a retired user share usable again.
- **Nonces.** Signing sessions never write this file. A session's nonces
  live only in its protocol thread and its one-time record in the signer's
  fenced ledger, so no crash, restore or rollback of this file brings a
  signing nonce back.

## Networked signing (signer-core and signer-net)

How a user plus `t` networked cores sign: give the coordinator a
`Cggmp24UserSignerEndpoint` for the user and a `RemoteSigner` per core.
Each core loads its per-user state with `with_user_state` and the user key
with `Signer::load_user_key`. The coordinator opens the user, then each core
with `SessionControl::OpenUserRelay` carrying the user's first messages for
it. The cores exchange their own rounds over peer frames. Every message to
or from the user goes through the coordinator: `UserRelay` controls carry
the user's messages to a core, and `SessionResult::ToUser` replies carry the
core's messages back, until every core reports itself prepared.
Signer-core refuses a cggmp24 user key through `Open`, `OpenFinalized` and
`OpenUser`.

## What still differs from the FROST version

- **Exactly `t` validators.** cggmp24 signs with exactly `t` validators.
  FROST accepts `t` or more.
- **Per-user aux generation.** Every user runs one aux generation with
  the whole committee after registration and after every committee change.
  It costs the user's device about 15 s natively, or about 73 s in
  WebAssembly (findings §3).
- **Partial identifiable abort**, the same as the network path (gap
  0001-15): bad partial signatures and failed round proofs are named, a
  round-3 `delta_j`/`S_j` inconsistent with the sender's secrets is not.
  FROST names every bad share.
- **Not built for ECDSA:**
  - attributable co-sign records (`CoSignRecord`, validator identity
    attestations);
  - passkey approval of user sessions;
  - company escrow recovery;
  - agent capabilities;
  - opt-in network delegation.

  Without network delegation, a set without the user party is always
  refused.
- **Bitcoin replay slots are outpoints**, not account nonces
  (`utxo_party`). The exit sweep uses its own `exit:` namespace.
- **Rotation is on the user signer.** The user calls
  `Cggmp24UserSigner::rotated`, which carries over its aux info.

## What is still open

- **Naman's review** of the ad-hoc composition, the per-user aux info
  (including validators reusing Paillier keys across users), the Feldman
  resharing (it has no complaint round and no agreement on the set of
  dealers), the rotation deals, and cggmp24 0.7.0.
- **The user's own state.** The user's aux info lives in memory only, on
  its `Cggmp24UserSigner`. Validators seal theirs (see above).
- **Transport and agreement.** Deals, sub-shares and aux messages are
  passed in process. In networked signing the cores' messages travel over
  signer-net's authenticated, encrypted peer links, but the user's
  point-to-point messages (rounds 1b and 2) pass through the coordinator,
  which can read them; cggmp24 asks for encrypted point-to-point channels.
  Production needs them encrypted end to end between the user and each
  core, and agreement on the public deal and view.
- **Capability flags.** `supports_refresh` stays `false`. The reshare is
  an unreviewed design and is not declared, as RFC 0001 §6.1/§7.4 require
  for anything that is not a reviewed backend protocol.
- **Not wired in.** The signer, coordinator (`Cggmp24Secp256k1UserDriver`,
  `Cggmp24UserSignerEndpoint`) and signer-net run cggmp24 user signing
  sessions. Signer-net does not run the per-user aux generation, the
  reshare or the exit sweep: the networked test enrolls offline and hands
  each core its sealed per-user state file. The signer
  derives the replay slot with `NativeNonceSlot::from_resources`, which
  takes exactly one resource, so a Bitcoin spend with several inputs is
  refused there; `utxo_party` signs one input per session.
- **The exit sweep covers only the UTXOs it was signed for.** New deposits
  need a new pre-signed sweep. A sweep is invalidated when one of its UTXOs
  is spent elsewhere.
- **Operation ids.** As with FROST, the backends do not check that two
  payloads under one operation id really are the same operation.
