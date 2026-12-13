# Super wallet user share (FROST Ed25519 and BIP340)

> **Not audited; never use with real funds.** The ad-hoc FROST key packages
> used here are new usage of FROST, outside the RFC 9591 analysis, and the
> sealed backup deal is a new construction. A specialist cryptography review
> by Naman, the named reviewer, of this code and of the exact
> `frost-ed25519` and `frost-secp256k1-tr` releases comes before any funded
> use.

## What it is for

Before this change, the validators shared a whole key and the user only
approved. Now a user's key for one signature scheme is

```text
X_u = A_u + X_net + tau_u*G
```

- `a_u` (`A_u = a_u*G`) is the user share. Only the user holds it.
- `x_net` is the network key, shared t-of-n among the validators.
- `tau_u` is a public tweak.

The validators cannot sign for `X_u` without the user, and the user cannot
sign without `t` validators. This document covers FROST Ed25519 (Solana)
and FROST BIP340 (Bitcoin Taproot, section
[BIP340 (Bitcoin Taproot)](#bip340-bitcoin-taproot)). Threshold ECDSA
(EVM, Bitcoin P2WPKH) is in
[super-wallet-ecdsa-user-share.md](super-wallet-ecdsa-user-share.md) and
reuses the same user party and per-user key id.

The design input is ETO's draft RFC, section "1. Super wallet keys". That
draft is not approved, and it is not part of this repository.

## How to use it

The full flow runs in
[`crates/crypto-provider-frost-ed25519/tests/user_share.rs`](../crates/crypto-provider-frost-ed25519/tests/user_share.rs).

1. **Network key.** The validators run the existing DKG (`run_dkg`, or
   `dkg_part1..3`). Each validator then calls `set_identity_key(seed)`, and
   calls `set_peer_identity(peer, key)` for every peer.
   With these keys every validator signs its signature share
   ([`signed_share`](../crates/crypto-provider-frost/src/signed_share.rs)),
   `aggregate` accepts only signed shares from validators, and
   `FrostEd25519UserSigner::with_validator_identities` gives the user side
   the same check, so `OicError::culprits` names a proven sender.
2. **Share secret.** The user picks one source:
   - **Wallet signature.** Call `enrollment_message(...)` to get `M(W)` in
     EIP-4361 form. The wallet signs it twice. Pass both signatures to
     `share_secret_from_ed25519_wallet(pk, M, sig1, sig2)`. Two different
     signatures are refused, so threshold and hedged wallets cannot use this
     source.
   - **Passkey.** Get the WebAuthn PRF output with salt `prf_salt(root_id)`
     and call `ShareSecret::from_prf_output`.
3. **Derivation and registration.** Compute
   `root_id = RootId::from_canonical_address(address)` (for Solana,
   `solana_root_id(pk)`) and `key = UserShareKey::derive(&root_id, &secret)`.
   Send `key.register(&root_id, rng)` to every validator's
   `register_user(&net_key_id, &registration)`. That call returns the public
   `UserKeyView`, including `address_key` (`X_u`).
4. **User signer.** Build
   `FrostEd25519UserSigner::new(key, view, rng)`. To require a passkey on
   every session, add `.with_passkey(PasskeyApprover::new(sec1, rp_id, origins)?)`.
5. **Each payload.** The payload's `required_key_id` is
   `UserKeyId::new(root_id, SchemeId::Ed25519Pure).key_id()`.
   1. Each of at least `t` validators calls
      `start_user_signing_session(session, net_key_id, payload, validators + [user.participant], &UserParty::new(user_key, slot, operation), ledger, generation)`.
      `slot` is the `(chain, account, nonce)` the transaction spends, and
      `operation` is an `OperationFamilyId` that stays the same for the
      original transaction and all its fee bumps.
   2. The user calls `start_session(session, payload, validators, slot, operation, approval)`.
   3. Every party's round-1 message goes to every other party.
   4. The coordinator calls
      `build_signing_package(user_round1_commitments(..) for each, message)`
      and sends round 2 to every party.
   5. Each party returns its share.
   6. `aggregate` on a validator, or on the user, returns a standard Ed25519
      signature under `X_u`. It is checked with `verify_strict`. If a share
      is bad, the error is `ErrorCode::MisbehavingParticipant` and
      `OicError::culprits` names every party (validator or user) whose share
      fails frost-core's per-share check against the ad-hoc package (test
      `a_bad_share_in_a_user_session_names_exactly_its_sender`).
   7. `CoSignRecord::collect(..)` followed by `.verify(roster, package)`
      names the validators that took part.

   Before releasing a share, each validator and the user claim
   `(slot, operation)` in their own ledger:
   - The same operation with new bytes at the same nonce is a **fee bump**,
     and it is accepted.
   - The same operation at a second nonce, on any chain, is refused.
   - A different operation at an already claimed nonce is refused.
6. **Rotation from W to W2.** Call
   `old.rotation_deal(&new, &view, rng)`. Every validator calls
   `accept_user_deal(net_key_id, &deal.public, &deal.shares[me])`. The user
   then builds a new signer from `new` and the returned view. The address
   stays the same.
7. **Committee change.** Each of at least `t` old validators calls
   `reshare_deal(net, dealers, new_committee, t')`. Each new member calls
   `reshare_receive(ceremony, old_descriptor, old_public_package, &deals)`.
   This also reshares each user's escrow dealing and keeps any pending
   recovery. Departing validators call `erase_key(net)`. Users fetch a fresh
   view with `user_view`.
8. **Company escrow recovery (opt-in at enrollment only).**
   1. The escrow holder creates its key with `UserShareKey::generate(rng)`.
   2. At enrollment the user calls
      `key.escrow_deal(&escrow_key, &root_id, &EscrowConsent { holder, delay_seconds }, &committee, t, rng)`.
      The delay must be at least `MIN_ESCROW_DELAY_SECONDS` (24 h).
   3. Every validator calls
      `register_user_with_escrow(net, &registration, &deal.public, &deal.shares[me])`
      instead of `register_user`. The returned view has an `escrow` section,
      and its `key_holders` list names the holder with `KeyPower::Recover`.
      There is no way to opt in after `register_user`.
   4. To recover, the holder signs `escrow_key.sign_escrow_request(&view, rng)`.
      Each validator calls `request_escrow_recovery(net, &root_id, &sig, now)`,
      which starts the delay. The pending recovery and its `ready_at` show in
      the view, so the wallet can notify the user.
   5. Until `ready_at`, the user can cancel with
      `key.sign_escrow_cancel(&view, rng)` and
      `cancel_escrow_recovery(net, &root_id, &sig)`.
   6. After the delay, `complete_escrow_recovery(net, &root_id, now)` makes
      the holder's point the user point. The address stays the same, and the
      old user share is refused.
   7. The holder hands the user a new share with an ordinary
      `rotation_deal`.
   8. The user can withdraw the consent at any time with the current share:
      `key.sign_escrow_withdrawal(&view, rng)` and
      `withdraw_escrow_consent(net, &root_id, &sig)`. The escrow dealing is
      erased, a pending recovery ends, and the holder leaves the record.
      Withdrawal is refused while an agent capability is in force, because
      the agent then holds the share.

   Users who did not opt in keep the hard rule: no factor exists that lets
   the company plus the quorum rebuild `a_u`.
9. **Backup factor recovery, without company escrow (opt-in at enrollment
   only).** Exit authority order (owner ruling): the wallet `W`'s key (the
   current share) is primary; the backup is secondary.
   1. The user derives the backup share with the same derivation and root
      id as step 2: `backup = UserShareKey::derive(&root_id, &backup_secret)`,
      where `backup_secret` comes from a second wallet's two signatures of
      its own `M(W2)`, or from a second passkey's PRF output.
   2. At enrollment the user calls
      `key.backup_deal(&backup, RecoveryFactor::SecondWallet /* or PasskeyPrf */, &ExitAuthority::default(), &root_id, &committee, t, rng)`.
      `ExitAuthority::default()` is the owner-delegated 24 h for `W` and
      7 days for the backup; the backup delay must be strictly longer. The
      deal is `a_u - a_backup + m_b`, where the mask
      `m_b = H_c("SW/backup-mask/v1" || "ed25519" || root_id || a_backup)`
      seals it: any `t` validators pooling their shares learn only the
      masked value. Then the device forgets `backup`.
   3. Every validator calls
      `register_user_with_recovery(net, &registration, escrow /* None or Some */, Some((&deal.public, &deal.shares[me])))`.
      The view's `backup` section shows the factor, the exit authority and
      any pending recovery. `key_holders` names both holders: the user
      (`Rotate`, `CancelRecovery`, ...) and `backup factor (<kind>) of sw-user:<root>`
      (`Recover`, `RestrictAgent`).
   4. While a backup is enrolled, `W`'s rotation waits the primary delay:
      `accept_user_deal_at(net, &deal.public, &share, now)` holds it, and
      `complete_user_rotation(net, &root_id, now)` applies it after the
      delay. `accept_user_deal` refuses it. The first rotation accepted
      wins; a second one is refused while it is pending and after it
      commits.
   5. After losing `W`, rebuild `backup` from the backup factor and sign
      `backup.sign_backup_request(&view, rng)`: a fresh proof of knowledge
      over `SW/recover/v1`, the root id, the network key, the current user
      point, the sealed deal's commitment and the attempt number. Each
      validator calls `request_backup_recovery(net, &root_id, &proof, now)`,
      which starts the backup delay.
   6. Until `ready_at`, `W` can cancel with
      `key.sign_backup_cancel(&view, rng)` and
      `cancel_backup_recovery(net, &root_id, &sig)`. The backup cannot
      cancel, and a cancelled request cannot be replayed.
   7. After the delay, send `backup.backup_unseal_mask(&view)` to every
      validator's `complete_backup_recovery(net, &root_id, &mask, now)`.
      Each checks `m_b*G == M_b`, unseals its share, retires the old point
      and makes `A_backup` the user point. The address stays the same, the
      lost share is refused, the backup is used up, and any agent
      capability ends. Then build a `FrostEd25519UserSigner` from `backup`.
10. **Lowering or revoking an agent capability.** The agent holds the user
    share, so only the backup factor can sign
    `backup.sign_agent_change(&view, &AgentCapabilityChange::Lower(cap) /* or Revoke */, rng)`
    for `change_agent_capability(net, &root_id, &change, &sig)`. Lowering
    must narrow (no new network, no more sessions). Revoking makes
    validators refuse every session of the current share, also after it
    rotates, and the share can no longer network-delegate. The share
    keeps its power to cancel a recovery (owner decision, 2026-12-07):
    the agent holds the same `a_u` as `W`, so removing the veto from it
    would remove `W`'s veto too, and a stolen backup factor could revoke
    and then recover unopposed. A rogue agent can at worst block recovery
    and freeze the wallet; it cannot sign. The
    change applies at once; it does not wait for the backup delay.

## BIP340 (Bitcoin Taproot)

Not audited; never use with real funds. Mainnet stays refused by
configuration (`oic_adapter_bitcoin::network::chain_profile` with
`mainnet_enabled = false`).

The same user share runs on a **separate** BIP340 network key in
`crates/crypto-provider-frost-secp256k1-tr` (`FrostTaprootProvider`, backend
id `frost-secp256k1-tr`, over the pinned `frost-secp256k1-tr` 2.2.0). BIP340
advises against one key for two schemes, so this key is never the ECDSA or
Ed25519 network key: run its own DKG under its own `KeyId`. The provider
and user-share code is the Ed25519 code: both crates compile
`crates/crypto-provider-frost/src` against their own `suite` module (curve
arithmetic, encodings, chain key and ad-hoc package hooks), so every step
above applies unchanged. Only these differ:

- **Curve id.** `c = "secp256k1/bip340"` in every `H_c`, so a BIP340 `a_u`
  and `tau_u` differ from the Ed25519 and ECDSA ones derived from the same
  share secret. Scalars are 32-byte big-endian; points 33-byte compressed
  SEC1.
- **Registration.** The proof of knowledge is a BIP340 signature by `a_u`
  over `lp("SW/register/v1") || lp(c) || lp(root_id) || lp(A_u)`.
- **Even Y and the key-path tweak.** `X_u = A_u + X_net + tau_u*G` is a full
  point; its x coordinate is the BIP341 internal key. Each user session
  moves its ad-hoc packages to the even-Y point and adds
  `t = hash_TapTweak(x(X_u))` (no script tree) with `frost-secp256k1-tr`'s
  own `Tweak` (`suite::adhoc_packages`), so user + any `t` validators sign
  for the output key `Q = even(X_u) + t*G`.
- **Address.** `UserKeyView::address_public_key()` returns the 32-byte
  x-only `x(Q)`; `user_share::p2tr_script(&view)` is `OP_1 <x(Q)>`, shown
  as `tb1p...` on signet and testnet4 (`bc1p...` on mainnet, refused while
  `mainnet_enabled` is off). Rotation, committee resharing, escrow and
  backup recovery keep `X_u`, so `Q` and the address stay byte-identical.
- **Spending.** Enrol `user_key_descriptor(network, user, view.address_public_key())`
  with `oic-adapter-bitcoin`: the key scheme `SchnorrBip340` picks a
  `rawtr(<x(Q)>)` wallet (profile version `psbt-v0-p2tr`), whose payloads
  are BIP341 key-path `SIGHASH_DEFAULT` digests. `assemble_signed_transaction`
  checks the 64-byte BIP340 signature and puts it alone in the witness.
  Fees: `max_vsize_taproot`; RBF works as for P2WPKH (same inputs, higher
  fee, `SEQUENCE_RBF`).

How to run it, in order (each step is a test in
`crates/crypto-provider-frost-secp256k1-tr/tests/taproot.rs`):

1. `run_dkg` on the validators with the BIP340 ceremony; `set_identity_key`
   and `set_peer_identity` as above.
2. `UserShareKey::derive(&root_id, &secret)`, then `register_user` on every
   validator with `key.register(&root_id, rng)`.
3. `FrostTaprootUserSigner::new(key, view, rng)`; per payload, the session
   steps of step 5 above with `USER_PROTOCOL_VERSION`
   (`frost-secp256k1-tr-user/1`).
4. Pass the signature to `BitcoinAdapter.assemble_signed_transaction` and
   broadcast the result.

| ETO AC | Test | Shows |
|---|---|---|
| AC1 | `ac01_same_share_secret_gives_the_same_p2tr_address` | the re-derived share gives the same `X_u`, `Q` and `tb1p` address, recomputed with `sha2`, `k256` and rust-bitcoin's `tap_tweak`; the share signs a spend from it |
| AC3 | `ac03_registration_without_a_proof_of_knowledge_is_rejected` | a rogue point and a missing proof are refused |
| AC4 / AC28 | `ac04_ac28_user_plus_5_of_7_sign_a_p2tr_key_path_spend_that_passes_consensus_script_verification` | three 5-of-7 subsets + user sign; each spend passes libbitcoinconsensus 26.0 with `VERIFY_TAPROOT`; the signature fails on another spend |
| AC5 | `ac05_validators_alone_cannot_sign_a_p2tr_spend` | all 7 validators without the user are refused; the user with 4 validators is refused |
| rotation | `rotation_keeps_x_u_and_the_p2tr_address_byte_identical` | the P2TR script and address are byte-identical after rotation; the new share spends |
| AC7 | `ac07_old_user_share_plus_quorum_cannot_sign_after_rotation` | the old share + 5 validators fails, naming the user |
| AC6 / AC26 | `ac06_ac26_reshare_to_5_of_9_keeps_the_p2tr_address_and_old_shares_no_longer_sign` | reshare (with a rotation offset) to 5-of-9 keeps the address; departed shares no longer sign |
| AC31 | `ac31_backup_recovery_keeps_the_p2tr_address_and_retires_the_lost_share` | backup recovery after the delay keeps the address |
| AC35 | `ac35_escrow_recovery_keeps_the_p2tr_address_after_the_delay` | escrow recovery and hand-over keep the address |
| even Y | `even_y_handling_signs_for_x_u_with_odd_and_even_y` | user keys with odd and even `Y` both spend |
| separation | `a_bip340_share_never_loads_into_another_backend_or_scheme` | the share refuses the Ed25519 backend id and the ECDSA scheme |
| network key | `network_key_alone_signs_a_p2tr_spend_for_the_dkg_output_key` | the 3-of-5 network key spends its own (DKG-tweaked) output |
| live | `live_signet_p2tr_spend_by_user_plus_5_of_7` (ignored) | prints the `tb1p` funding address; with `OIC_SIGNET_UTXO` signs and prints a spend to broadcast. First run on testnet4: txid `813aca3def8ca2431a653c1ad037814846c917e253a5ad097358427ac23a9c86` |

Three mutations were each caught by 8 of the 12 tests (script kept outside
the repository): no BIP341 tweak of the ad-hoc packages, an untweaked
address key, and tweaking the key package but not the public package.

What is still open for BIP340:

- Taproot user keys run at the provider boundary only: the coordinator,
  signer-core and signer-net drivers are not wired for them yet.
- Key path only: no script-path spends, no `tr()` with a script tree, no
  MuSig2; the PSBT decoder refuses BIP-371 Taproot fields.
- Naman's review must cover the tweaked ad-hoc packages and
  `frost-secp256k1-tr` 2.2.0.

Verify: `cargo test --locked -p oic-crypto-provider-frost-secp256k1-tr --test taproot`

## What landed, requirement by requirement

| # | Requirement | Where | Shown by test |
|---|---|---|---|
| 1 | Share secret: wallet signature asked twice, or passkey PRF with salt `H("SW/prf/v1" \|\| root_id)`; a hedged or threshold wallet is refused and offered PRF or delegation | `oic_crypto_provider::{ShareSecret, prf_salt, enrollment_message}`, `user_share::share_secret_from_ed25519_wallet` | `share_secret_sources_and_derivation`, `ac2_hedged_wallet_signer_is_refused_and_prf_or_delegation_is_offered`, `wallet_share_secret_refuses_differing_or_empty_signatures`, `enrollment_message_is_deterministic_eip4361_and_refuses_injection` |
| 2 | Derivation of `a_u`, `tau_u`, `root_id`, and `X_u = A_u + X_net + tau_u*G` | `RootId`, `UserShareKey::derive`, `FrostEd25519Provider::register_user` | `user_plus_any_three_of_five_validators_sign_for_the_user_address` (recomputes `X_u` independently), `ac1_same_share_secret_yields_an_identical_solana_address` (also `_aptos_`, `_sui_` and `_xrpl_address`, each against the chain adapter's `derive_address`), `root_id_and_prf_salt_match_an_independent_sha256` |
| 3 | Registration with a Schnorr proof of knowledge bound to `root_id`, the curve, and `SW/register/v1` | `UserShareKey::register`, `UserRegistration::verify` | `ac3_registration_without_a_proof_of_knowledge_is_rejected` (refuses a missing proof and the rogue point `Y - X_net - tau*G`) |
| 4 | Ad-hoc FROST, with `s'_j = w_j * (lambda'_j)^-1`, run by user + any t validators; neither side signs alone | `user_share::build_adhoc`, `FrostEd25519UserSigner` | all ten 3-of-5 subsets in `user_plus_any_three_of_five_validators_sign_for_the_user_address`; `ac4_user_plus_5_of_7_committee_sign_and_verify_strict_accepts`; `validators_alone_cannot_sign_for_the_user`; `user_alone_cannot_sign` |
| 5 | `CryptoProvider` accepts a user party and a per-user key id; nonce records keyed by `(chain, account, nonce)`, also on the user side. Owner decision: bind once at the operation level, so fee bumps are allowed | trait change below; `NativeNonceSlot`, `UserParty::operation`; `InMemoryLedger`/`FileLedger::claim_native_nonce` | `fee_bump_of_the_same_operation_at_the_same_nonce_is_accepted_on_both_sides`, `the_same_operation_at_a_second_nonce_is_refused_on_both_sides`, `a_different_operation_at_a_claimed_nonce_is_refused_on_both_sides`, `native_nonce_slot_binds_one_operation_and_survives_reopen` |
| 6 | Rotation `d = a_old - a_new`, shared t-of-n with commitments; old point refused; per-user state reshared when the committee changes | `UserShareKey::rotation_deal`, `accept_user_deal`, `reshare_deal`/`reshare_receive`, `erase_key` | `rotation_keeps_the_address_and_refuses_the_old_share`, `ac7_after_rotation_the_old_user_share_and_the_quorum_cannot_sign`, `a_tampered_deal_share_or_commitment_is_refused`, `committee_change_reshares_network_and_per_user_state`, `ac6_ac26_reshare_to_5_of_9_keeps_addresses_and_old_shares_no_longer_sign` |
| 7 | Recovery never lets the quorum rebuild `a_u`. Owner decision: company escrow is opt-in at enrollment, runs only after a delay the user can cancel, and the wallet record names the holder; users who did not opt in keep the hard rule | `check_recovery_factor(factor, consent)`; validator ceremonies and resharing refuse `sw-user:` participants; `EscrowConsent`, `UserShareKey::escrow_deal`, `register_user_with_escrow`, `request_/cancel_/complete_escrow_recovery`, `UserKeyView::{escrow, key_holders}` | `recovery_never_lets_the_quorum_rebuild_the_user_share`, `recovery_factors_the_quorum_could_rebuild_are_refused`, `ac35_escrow_recovery_is_refused_for_users_who_did_not_opt_in`, `ac35_escrow_recovery_waits_for_the_delay_and_the_user_can_cancel`, `ac35_escrow_consent_is_withdrawn_only_with_the_user_share` |
| 8 | Attributable co-signing: each validator signs its own commitment | round-1 attestation with an Ed25519 identity key; `CoSignRecord` | `co_sign_record_names_each_validator_and_refuses_forgery` |
| 9 | Delegation: capped agent capability, lowered or revoked only with a factor the agent does not hold (the backup); network delegation only by opt-in | `AgentCapability`, `AgentCapabilityChange`, `grant_agent_capability`, `change_agent_capability`, `UserShareKey::network_delegation_deal` | `agent_capability_caps_sessions_and_networks`, `agent_capability_is_lowered_or_revoked_only_with_the_backup_factor`, `agent_capability_can_only_be_lowered_and_each_change_binds_the_current_cap`, `network_delegation_is_opt_in` |
| 10 | Passkey approval of the user-side session, checked with `oic-webauthn` | `PasskeyApprover`, `user_session_approval_hash` | `passkey_assertion_approves_the_user_side_session` (real P-256 assertions) |
| 11 | Recovery after losing the user's factor, without escrow: a backup (second wallet or passkey PRF) enrolled at enrollment; `a_u - a_backup` pre-dealt t-of-n with commitments, sealed so the quorum (or the company plus the quorum) cannot use it; activated only by a fresh proof from the backup bound to `root_id` and `SW/recover/v1`; the old point is refused and the address kept | `UserShareKey::{backup_deal, sign_backup_request, backup_unseal_mask}`, `register_user_with_recovery`, `request_/complete_backup_recovery`, `recover_statement`, `UserKeyView::backup` | `ac31_backup_recovery_waits_for_the_longer_delay_and_keeps_the_address`, `ac31_backup_recovery_is_refused_without_the_backup_factors_proof` |
| 12 | Exit authority order (owner ruling): `W` primary, at once or after its delay; the backup only after a strictly longer delay, cancellable by `W`; the record names both holders; defaults 24 h and 7 days | `ExitAuthority` (`Default`, `check`), `accept_user_deal_at`, `complete_user_rotation`, `cancel_backup_recovery`, `UserKeyView::pending_rotation` | `ac31_first_committed_rotation_wins_and_a_concurrent_second_is_refused`, `ac31_w_cancels_a_pending_backup_recovery_during_the_veto_delay`, `ac31_backup_delay_must_be_strictly_longer_than_the_primary_delay`, `ac31_exit_authority_orders_the_primary_before_a_strictly_slower_backup` |
| 13 | Signer, coordinator and signer-net call `start_user_signing_session` for user keys (`sw-user-key/<scheme>/<root>`, user party `sw-user:<root>`) | `user_key_descriptor`, `Signer::load_user_key`, `oic_signer::user_party`, `FrostEd25519UserDriver`, `UserSignerEndpoint`, `SessionControl::OpenUser` | `ac04_user_plus_five_of_seven_validators_sign_a_solana_transfer_in_process`, `ac04_user_plus_two_signer_core_processes_sign_for_the_user_address` |
| 14 | No route signs a user key without the user side and its passkey approval | user check in `Signer` step 1, `FrostEd25519UserDriver::check_participants`, `UserSignerEndpoint` + `PasskeyPrompt`, the API's `UserDesk` (verifies the device's passkey assertion with `oic-webauthn`), signer-core refuses `Open`/`OpenFinalized` for user keys | the four `ac05_*` tests below, `user_key_enrollment_passkey_and_device_signing_over_http`, `d2_refuses_a_super_wallet_user_key_open_even_after_a_finalized_release` |
| 15 | `CoSignRecord` attestations recorded per issuance | `Issuance::co_sign` (`UserCoSign`) | both `ac04_*` tests verify it against the identity keys |
| 16 | Per-user validator state sealed at rest, reloaded on restart, resharded on a committee change, fenced against rollback | `FrostEd25519Provider::with_user_state` (oic-at-rest, `ExternalHighWater`); `oic-node` cores (`corerun::provider`) | `ac20_per_user_state_survives_a_restart_sealed_at_rest`, `ac20_backup_pending_rotation_and_revoked_agent_survive_a_restart`, `ac20_restored_older_user_state_is_refused`, `ac26_committee_change_reshares_into_sealed_state_that_survives_a_restart`, `ac20_restart_keeps_user_state_and_slot_claims_and_refuses_snapshot_rollback`, `users_registered_offline_are_loaded_by_every_core_at_start` |
| 17 | Golden vectors for `root_id`, PRF salt, `a_u`, `tau_u` (and `A_u`, `tau_u*G`, `X_u`) | `tests/golden-vectors/vectors/super-wallet.json` | `super_wallet_vectors_match_an_independent_derivation` |

## How the user share is wired into signing

Not audited; never use with real funds.

### Over the HTTP API (`services/api`)

1. Give the API a `UserDesk` (`UserDesk::new(store, registry, reply_timeout)`)
   in `Api::users`, and the same `Arc` to its coordinator with
   `SigningCoordinator::with_user_endpoints`. `registry` is your
   `UserRegistry`: it calls `register_user` on every validator of the
   network key and then `Signer::load_user_key`.
2. `POST /v1/users` (`manage_users` or `administer` on every vault) with
   `{ network_key_id, registration }`, where `registration` comes from
   `key.register(&root_id, rng)`. The API checks the proof of knowledge
   first and refuses a missing or wrong proof, or a rogue point under a
   copied proof (403 `INVALID_SIGNATURE`), before any validator is called.
   The reply holds `key`, the user key descriptor at `X_u`: enroll a wallet
   with it (`POST /v1/vaults/{id}/wallets`) and list `sw-user:<root>` after
   at least `t` validators in the key's participant set.
3. `POST /v1/users/{root}/passkeys` with the passkey's SEC1 P-256 key, RP id
   and exact origins (checked with `oic-webauthn`; 400 when invalid, 409
   when another one is already registered).
4. Submit the intent as usual. The API never holds `a_u`. The user's device
   polls `GET /v1/users/{root}/sessions` (a bearer with `submit` on the
   wallet's vault) and answers each step with
   `POST /v1/users/{root}/sessions/{session}`:
   - `open`: run the user side (a `UserSignerEndpoint` around the
     `FrostEd25519UserSigner`), and answer `opened` with the round-1
     message and a passkey assertion over the step's `statement`. The API
     verifies the assertion itself with `oic-webauthn` and refuses a missing
     assertion, or one over another statement, before release (403
     `INVALID_SIGNATURE`): nothing is issued and the reservation is returned.
   - `release`: feed the messages, release, and answer `released` with the
     share.
   - `abort`: answer `aborted`.

Verify: `cargo test -p oic-service-api --test http_flow user_key`

#### Lifecycle over the API (not audited; never use with real funds)

Every write (and `GET /v1/user-networks/{key}`) needs the `manage_users`
scope (`Scope::ManageUsers`) or `administer` on every vault; reads keep
`read`, and the session relay keeps `submit` on the wallet's vault. Give a
console bearer `manage_users` rather than an administrator token. Each
write is forwarded to every validator (`UserRegistry::call`) and returns
their common `UserKeyView`.
Deals never reach the API in plaintext: the device seals each validator's
share to that validator's Ed25519 identity key (`UserDeal::seal`,
`BackupDeal::seal`, `EscrowDeal::seal`; ECIES on Edwards25519 with
ChaCha20-Poly1305, bound to the participant, root, deal kind and
commitment). Read the identities from `GET /v1/users/{root}`
(`validator_identities`), or before enrollment from
`GET /v1/user-networks/{key}`.

| Step | Route (scope `manage_users` or `administer`) | Body |
|---|---|---|
| Enroll with backup or escrow | `POST /v1/users` | `{network_key_id, registration, backup?, escrow?}` (sealed deals) |
| Rotate | `POST /v1/users/{root}/rotations`, `.../rotations/complete`, `.../rotations/cancel` | `{deal}`, `{}`, `{signature}` (`sign_rotation_cancel`, current share) |
| Network delegation (irreversible) | `POST /v1/users/{root}/network-delegation` | `{deal}`; refused (`UNSUPPORTED_CAPABILITY`) until validator-only signing is wired, because a delegated user could not spend through the API |
| Replace the approval passkey after a rotation or recovery | `POST /v1/users/{root}/passkeys` | `{public_key_sec1, rp_id, allowed_origins, signature}` (`sign_approval_passkey`, current share); refused while the share is the one in force when the passkey was registered |
| Backup recovery | `POST /v1/users/{root}/recoveries`, `/cancel`, `/complete` | `{proof}`, `{signature}`, `{mask}` |
| Escrow recovery | `POST /v1/users/{root}/escrow/requests`, `/cancel`, `/complete`; `.../escrow/withdraw` | `{signature}`, `{signature}`, `{}`; `{signature}` |
| Agent | `POST /v1/users/{root}/agent`, `.../agent/change` | `{capability, signature}`, `{change, signature}` |
| Wallet at `X_u` (local stack only) | `POST /local/v1/users/{root}/wallet` | none; replies `{wallet, material_enrollment, signers_activate_at}` |

Delays use the API's clock. A held rotation, a backup or escrow recovery
request, and the cancel or completion that ends each, append a signed
`user.*` event (`{root_id, attempt, ready_at}`) to `GET /v1/events`, so a
console or webhook can alert the user while they can still cancel.

The browser device is `apps/super-wallet-device` (WASM): it derives `a_u`
from a passkey PRF output or two wallet signatures of `M(W)`, registers,
answers session steps, signs the lifecycle statements and seals deals.
`a_u` never leaves it. Build with
`apps/super-wallet-device/build-web.sh <out dir>`.

Verify: `cargo test --locked -p oic-service-api --test http_flow user_key && cargo test --locked -p oic-super-wallet-device`

#### On the local stack (development only; not audited, never use with real funds)

The handoff's `console.json` bearer holds `read`, `propose`, `submit` and
`manage_users`, so a console drives a user end to end with it:
`GET /v1/user-networks/<solana key id>`, `POST /v1/users`,
`POST /v1/users/{root}/passkeys`, then one call,
`POST /local/v1/users/{root}/wallet` (no body). That call enrolls the
Solana wallet `sw-user-wallet-<root hex>` at `X_u` in vault `operating`,
approves the configuration proposal with both development admins, adds the
user key and the wallet to every running signer's material enrollment, and
replies `{wallet, material_enrollment, signers_activate_at}`; calling it
again returns the same wallet. `signers_activate_at` is `null` when every
signer holds the enrollment in force; when signer governance sets a
privilege expansion delay it is the time the signers put it in force, and
until then they refuse envelopes from the wallet. It answers 409 on an
install without `development-admin-keys.json`, and 403, before the wallet
goes active, when the development admins lack the signer quorum.
Fund `X_u` with the simulator operator bearer (`POST /local/v1/controls`
with `"to": "0x<X_u hex>"`; the console has no simulator control), then
create intents from the wallet as usual while the device answers
`GET /v1/users/{root}/sessions`.

Verify: `cargo test --locked -p oic-service-local-stack --test money_loop super_wallet`

### On `oic-node` (development topology)

1. Run `oic-node ceremony --base <dir>` to generate the network key.
2. Stop the three signers and run
   `oic-node register-user --base <dir> --registration <registration.json>`.
   It refuses a registration whose proof does not verify, registers it with
   every signer's sealed per-user state, checks that all three return the
   same view, prints the view, and enrolls the user key descriptor.
3. Start the signers again. Each core reloads `<node dir>/user-state` (sealed
   with the node's at-rest key, fenced by a high-water mark kept beside the
   ledger witness, outside the node directory), loads the network key and
   then every registered user key before the ceremony store is scanned, and
   serves user-key sessions over `SessionControl::OpenUser`. Its co-sign
   identity key is its `peer.key`, so the roster's participant keys verify
   its attestations.

Verify: `cargo test -p oic-service-node-runner users`

### Inside the services

1. **Key.** A validator loads the network key as before, then
   `Signer::load_user_key(network_key_id, &UserKeyId)`. The descriptor is
   `oic_crypto_provider::user_key_descriptor(network, user, X_u)`: key id
   `sw-user-key/<scheme>/<root>`, public key `X_u`, the network key's
   committee and threshold, and `recovery_profile`
   `sw-user-share/v1;network-key=<id>`. The administrative quorum enrolls
   that descriptor and the wallet at `X_u`.
2. **Signer.** For a user key, step 1 requires the user party
   `sw-user:<root>` in the participant set besides at least `threshold`
   validators. The signer derives the `UserParty` itself
   (`oic_signer::user_party`): the replay slot from its own adapter's
   resource claims (`NativeNonceSlot::from_resources`), the operation from
   the envelope's `operation_family_id`. It then calls
   `start_user_signing_session`; the one-time record and peer messages use
   the network key id.
3. **Coordinator.** `driver_for` picks `FrostEd25519UserDriver` for a user
   key; it refuses a set without the user party before reservation. The
   user party is a `UserSignerEndpoint`: it re-runs the policy checks with
   its own `PolicyVerifier`, asks a `PasskeyPrompt` for an assertion over
   `user_session_approval_hash` of exactly that session, and claims
   `(slot, operation)` in the user's own ledger before its share leaves.
   `Issuance::co_sign` holds the `CoSignRecord` and the signing package.
4. **Signer network.** The user's public round-1 message reaches each
   signer-core in `SessionControl::OpenUser`; the core answers with its own
   round-1 message (`SessionResult::Round1`), which the coordinator passes
   to the user. Cores exchange round 1 and the signing package among
   themselves as before, over protocol `frost-ed25519-user/1`. A core
   refuses `Open` and `OpenFinalized` for a user key.
5. **State.** `FrostEd25519Provider::with_user_state(path, AtRestKey,
   high_water)` seals the per-user state (addend shares, retired points,
   agent caps with their used sessions and revocation, escrow shares,
   pending escrow recoveries, sealed backup shares, pending backup
   recoveries, and primary rotations held for their delay with their dealt
   share; format `oic-frost-ed25519-user-state/v2`) after every change,
   reloads it at start, and refuses a copy older than the external
   high-water mark.

## Acceptance criteria (ETO) covered here

| AC | Test | Command |
|---|---|---|
| AC1 (Solana, Aptos, Sui, XRPL) | `ac1_same_share_secret_yields_an_identical_solana_address`, `ac1_same_share_secret_yields_an_identical_aptos_address`, `ac1_same_share_secret_yields_an_identical_sui_address`, `ac1_same_share_secret_yields_an_identical_xrpl_address` | `cargo test -p oic-crypto-provider-frost-ed25519 --test user_share ac1_` |
| AC4 (in process, 5-of-7) | `ac04_user_plus_five_of_seven_validators_sign_a_solana_transfer_in_process` | `cargo test -p oic-service-coordinator --test user_share` |
| AC4 (networked, user + 2-of-3 core processes) | `ac04_user_plus_two_signer_core_processes_sign_for_the_user_address` | `cargo test -p oic-service-signer-net --test network ac04` |
| AC4 (networked, user + 5-of-7 core processes; about 70 s, CI job "Topology qualification") | `ac04_user_plus_five_of_seven_signer_core_processes_sign_for_the_user_address` | `cargo test -p oic-service-signer-net --test network ac04_user_plus_five_of_seven -- --ignored` |
| AC3 (api) | `user_key_enrollment_passkey_and_device_signing_over_http` (forged proof and rogue point refused by `POST /v1/users`) | `cargo test -p oic-service-api --test http_flow user_key` |
| AC5 (api) | `ac05_api_submit_never_signs_a_user_key_without_the_user_side`; `user_key_enrollment_passkey_and_device_signing_over_http` (no passkey assertion, or one over another statement, refused before release) | `cargo test -p oic-service-api --test http_flow user_key` |
| AC5 (coordinator) | `ac05_coordinator_refuses_a_user_key_job_without_the_user_party`, `ac05_user_key_job_without_the_passkey_approval_aborts_before_issuance` | `cargo test -p oic-service-coordinator --test user_share` |
| AC5 (signer) | `ac05_signer_refuses_a_reserved_user_key_envelope_without_the_user_party` | same |
| AC5 (signer-core over signer-net) | refusal of `Open` inside `ac04_user_plus_two_signer_core_processes_sign_for_the_user_address` | `cargo test -p oic-service-signer-net --test network ac04` |
| AC20 | `ac20_restart_keeps_user_state_and_slot_claims_and_refuses_snapshot_rollback`; `ac20_per_user_state_survives_a_restart_sealed_at_rest`; `ac20_backup_pending_rotation_and_revoked_agent_survive_a_restart`; `ac20_restored_older_user_state_is_refused` | `cargo test -p oic-service-coordinator --test user_share`; `cargo test -p oic-crypto-provider-frost-ed25519 --test user_share` |

## The trait change (exact, additive)

`oic-crypto-provider` gains a `user_share` module, re-exported at the crate
root. It holds `RootId`, `UserKeyId`, `NativeNonceSlot`, `UserParty`,
`ShareSecret`, `AgentCapability`, `RecoveryFactor`, `EscrowConsent`,
`KeyHolder`, `KeyPower`, and the helper functions. The crate also gains two trait methods. Both have defaults that
refuse, so existing implementors compile unchanged:

```rust
// OneTimeStateLedger
fn claim_native_nonce(&self, slot: &NativeNonceSlot, operation: &OperationFamilyId) -> OicResult<()>;
// default: Err(UnsupportedCapability)

// CryptoProvider
fn start_user_signing_session(
    &self,
    session_id: &SigningSessionId,
    key_id: &KeyId,                 // the network key (x_net)
    payload: &NativeSigningPayload, // required_key_id == user.key.key_id()
    participants: &[ParticipantId], // validators + user.participant
    user: &UserParty,               // { participant, key: UserKeyId { root_id, scheme }, nonce_slot, operation }
    ledger: &dyn OneTimeStateLedger,
    signer_generation: Epoch,
) -> OicResult<ProtocolStep>;
// default: Err(UnsupportedCapability)
```

The other two session calls stay the same: `advance_protocol` and
`aggregate` serve user sessions too. The per-user key id
`sw-user-key/<scheme>/<root hex>` is the payload's `required_key_id`. The
user participant id is `sw-user:<root hex>`.

## Tests and commands

```sh
source ~/.cargo/env
cargo test -p oic-crypto-provider -p oic-one-time-state-ledger -p oic-crypto-provider-frost-ed25519
cargo test -p oic-crypto-provider-frost-ed25519 --test user_share   # about 165 s unoptimized (5-of-7 and 5-of-9 tests)
cargo clippy -p oic-crypto-provider -p oic-one-time-state-ledger -p oic-crypto-provider-frost-ed25519 --all-targets
```

The tests are:

- `crates/crypto-provider/tests/user_share.rs`: 11 tests plus 5 doctests.
- `crates/one-time-state-ledger/tests/ledger.rs`:
  `native_nonce_slot_binds_one_operation_and_survives_reopen`. It checks
  the in-memory ledger and the file ledger, including after a reopen.
- `crates/crypto-provider-frost-ed25519/tests/user_share.rs`: 41 end-to-end
  tests. Names starting `acNN_` trace ETO acceptance criteria; AC1 covers
  the Solana, Aptos, Sui and XRPL addresses of `X_u`; AC4, AC6/AC26
  and AC7 run at the real committee sizes 5-of-7 and 5-of-9. They include
  the sealed-state restart (also for backup, pending rotation and revoked
  agent state), rollback and committee-change tests.
- `services/coordinator/tests/user_share.rs`: 6 tests through the
  coordinator and the `Signer` boundary (AC4 5-of-7, AC5, AC20, the
  operation-level slot binding against a forked authority).
- `services/signer-net/tests/network.rs`:
  `ac04_user_plus_two_signer_core_processes_sign_for_the_user_address`.
- `services/signer-net/tests/network.rs`:
  `ac04_user_plus_five_of_seven_signer_core_processes_sign_for_the_user_address`
  (`#[ignore]`; seven core processes).
- `services/api/tests/http_flow.rs`:
  `ac05_api_submit_never_signs_a_user_key_without_the_user_side` and
  `user_key_enrollment_passkey_and_device_signing_over_http`.
- `services/node-runner` (unit test in `src/users.rs`):
  `users_registered_offline_are_loaded_by_every_core_at_start`.
- `services/signer-core/tests/finalized.rs`:
  `d2_refuses_a_super_wallet_user_key_open_even_after_a_finalized_release`.
- `tests/golden-vectors`: `super-wallet.json` and
  `super_wallet_vectors_match_an_independent_derivation`. Each nonce rule is shown on each side separately: once with a user
  client that lost its records, and once with validators that lost theirs.

They check signatures with `ed25519-dalek` `verify_strict`. They recompute
`a_u`, `tau_u`, `root_id`, and `X_u` with `sha2` and `curve25519-dalek`,
independently of the code under test.

Seven mutations of the code were each caught by a test:

- Signing with `lambda'` instead of its inverse.
- Validators skipping the nonce claim.
- Validators skipping the attestation check.
- The ledger not checking operation → nonce.
- The ledger not checking nonce → operation.
- Skipping the escrow delay check.
- Dropping the escrow during a committee change.

For backup recovery, the exit authority order, agent changes and escrow
withdrawal, 13 more mutations were run (script kept outside the
repository; each applied alone, then reverted). 12 were caught:

- Skipping the backup's recovery proof check.
- Skipping the backup delay check, and using the primary delay for the backup.
- Allowing a backup delay equal to the primary delay.
- Dealing `a_u - a_backup` unsealed (no mask).
- Checking `W`'s cancel under the backup's point.
- Applying a primary rotation without its delay.
- Checking an agent change under the user's point (the agent's share).
- Not checking that a change only lowers the cap.
- Not enforcing a revoked agent.
- Dropping the backup during a committee change.
- Allowing escrow withdrawal under an agent capability.

One survived and is equivalent: skipping the `m_b*G == M_b` check, because
a wrong mask then fails the unsealed-share check with the same error.

## What is still open

- **Specialist cryptography review by Naman**, before any funded use. It
  must cover the ad-hoc packages, resharing of per-user addends, the sealed
  backup deal (`a_u - a_backup + m_b` with a hash-derived mask, and its
  resharing), and `frost-ed25519` 2.2.0.
- **FROST version.** This uses `frost-ed25519` 2.2.0, which OIC pins. ETO's
  draft targets FROST 3.0. Only public 2.x APIs are used: `KeyPackage::new`,
  the two-argument `PublicKeyPackage::new`, `PublicKeyPackage::from_commitment`,
  `keys::split`, and `SecretShare::verify`. A port to 3.0 must recheck these.
- **ETO spike.** ETO's spike crate was a stub with no results and no report,
  so none of its evidence is reused. The byte encodings follow its design:
  length-prefixed `H_c` over SHA-512, and `root_id` with no length prefix.
- **Backup factor recovery (step 9), what it does not do.**
  - A backup can be enrolled at enrollment only, and is used up by one
    recovery. It cannot be added later, replaced, or withdrawn, and a new
    one is not dealt after a recovery.
  - The mask `m_b` is a hash of `a_backup`. Its secrecy against the quorum
    rests on `a_backup` staying secret; Naman's review must check this
    construction. `m_b` is revealed at completion, after which the
    validators hold `a_u(enrollment) - a_backup`; `a_u` is retired by then.
  - A committee change drops a pending primary rotation; the user deals it
    again. Pending backup recoveries are kept, with the latest `ready_at`.
  - Validators' clocks: as for escrow below, each validator passes its own
    `now`.
  - Backup recovery of a network-delegated user is refused.
  - A stolen backup factor cannot take the wallet while `W` watches and
    cancels, but it can lower or revoke an agent capability at once. That
    stops the agent signing, but the share still cancels the thief's
    backup recovery. The trade-off: a rogue agent can block a backup
    recovery for good, and escrow recovery too: the user share cancels an
    escrow attempt as well (owner rule: escrow waits for a delay the user
    can cancel), and the holder cannot complete without a pending attempt.
    Neither recovery path gets past an agent that keeps cancelling; the
    wallet stays frozen, not spent. Users should delegate only to an agent
    they would trust to hold that veto.
- **Escrow details.**
  - The delay is measured with the `now` that each validator passes in from
    its own clock. A trusted time source, and limits on clock skew, are
    open. After a committee change the latest `ready_at` is kept.
  - Notifying `W` of a pending recovery is the wallet's job. The view
    exposes the pending recovery.
  - Withdrawal (step 8.8) is final; a user cannot opt in again. It is
    refused while an agent capability is in force.
  - Escrow recovery of a network-delegated user is refused.
- **Per-user state rollback needs the mark kept apart.** `with_user_state`
  detects a restored older copy only when the `ExternalHighWater` mark lives
  outside the storage that is rolled back (as for the fenced ledger).
  Rolling back the file and its mark together is not detected locally.
  `oic-node` keeps the mark beside its ledger witness, outside the node
  directory.
- **Agent capability lifecycle.** Lowering and revoking need the backup
  factor, so a user with no backup still cannot change an agent's cap. A
  cap persists across rotation; only a backup recovery clears it. A lowered
  cap keeps each validator's session count.
- **Network delegation** cannot be undone, and rotating a delegated user is
  refused. The API refuses delegation for now: it, the coordinator's user
  driver and the signer still put the user party in every session, which a
  delegated key refuses, so a delegated user could not spend.
- **Approval passkey after recovery.** A recovery that replaced a lost
  passkey also lost the approval passkey. The current share signs a new one
  (`sign_approval_passkey`), and the API accepts it only once the user
  point differs from the one in force at registration, so a thief with an
  unchanged share cannot swap it.
- **Operation ids.** The caller must give every candidate of one operation
  the same `OperationFamilyId` and use a fresh id for each new operation.
  The backends check the binding, but they do not check that two payloads
  really belong to the same operation (for example, the same recipient and
  amount). That check belongs to the signer's native-bytes verification
  (ETO signer rule 2).
- **Transport and agreement.** Deals, reshare sub-shares, and round messages
  are passed in-process. Production needs encrypted point-to-point delivery
  of each share, and agreement among validators on the identical public
  deal, reshare deal, and user view. The user should fetch the view from
  several validators and compare them.
- **The user side does not check validators' identity attestations.** The
  coordinator's `CoSignRecord::verify` does, and so does each validator for
  its peers.
- **Share refresh (A33).** A refresh of the network key
  (`docs/share-refresh-and-repair.md`) keeps every user's address and moves
  the views to the new epoch, but a validator holding a rotation addend, an
  escrow share, a backup share or a held pending-rotation share for the key
  refuses it; move such keys with the committee change (`reshare_deal` /
  `reshare_receive`) instead. Lost-share repair refuses `sw-user:` participants as target or
  helper.
- **Departed validators.** `erase_key` clears memory. Sealed copies and
  former committees remain a risk, as ETO's draft states.
- **ECDSA.** Backup recovery, the exit authority order, agent changes and
  escrow withdrawal exist for the FROST backends (Ed25519 and BIP340) only. The cggmp24 backend has
  no user share yet (see `docs/super-wallet-ecdsa-findings.md`).
- **Wiring limits.**
  - The API's `UserDesk` keeps pending device steps in memory. A step that
    is not answered within `reply_timeout` refuses the job
    (`ApprovalRequired`; at `open` nothing is issued and the reservation is
    returned). Pending steps do not survive an API restart; the intent is
    then left dispatching, as after any interrupted submit. The device reaches the API by bearer-authenticated polling;
    a push channel to the device is open. `UserRegistry` is a trait: a
    deployment supplies the transport to its validators, and the API
    trusts its answers only when every validator returns the same view.
  - Without a desk, `/v1/users` routes answer `UnsupportedCapability` and a
    user-key submit is refused as before (`ac05_*`).
  - D2 refuses user keys on purpose (`docs/signer-network.md`, "Super wallet
    user keys in D2"): a D2 user approval would come after the finalized
    Release. Supporting them needs the approval and commitment ordered into
    the finalized reservation.
  - `oic-node register-user` needs the signers stopped, and the development
    admins enroll the user key from `admin-ceremony/`, as for the chain key.
    The `oic-node` topology runs three signers; user + 5-of-7 over real
    processes runs in the signer-net harness.
  - A user session's replay slot comes from exactly one adapter resource;
    transactions that claim several resources (for example several Bitcoin
    inputs) are refused for user keys.
  - The user party does not check the release receipt; the validators do,
    and its share alone signs nothing.
  - The lifecycle routes forward each call to every validator and accept
    the result only when all return the same view. Events (`user.*` in
    `GET /v1/events`) are appended after the validators commit; if
    appending fails, the route reports an error although the change took
    effect. A device still using a rotated-out share reaches release and
    the job ends `ISSUANCE_UNCERTAIN` naming the user, rather than being
    refused before release.
  - The local stack signs material enrollments for user keys and wallets
    with its own development admin keys (`POST /local/v1/users/{root}/wallet`);
    installs without `development-admin-keys.json` get 409.
  - The WASM device (`apps/super-wallet-device`) keeps its replay-slot
    ledger in memory per `DeviceSession`, so it only guards one page's
    lifetime; the validators keep the durable slot claims. It rechecks the
    envelope's commitments, key, session, deadline, payload and statement,
    but not admin or receipt signatures, grants or evidence; the
    validators check those.
- **Share-to-stake mapping** and the record format for ETO attestations are
  ETO open question 6.
