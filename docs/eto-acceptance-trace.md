# ETO acceptance-criteria trace (wallet criteria)

How to trace an ETO wallet acceptance criterion (AC) to the OIC test that
checks it: find the AC below, run its command from the repository root, and
look for the named test in the output. Test names start with `acNN_` so
`cargo test <prefix>` selects them.

Not audited; never use with real funds. A specialist cryptography review
(Naman) comes before any funded use. Nothing here is a security claim: a
passing test shows the behaviour on the inputs the test uses, nothing more.

Verify: run each command below; every listed test reports `ok`.

## Commands

| Key | Command |
|---|---|
| FROST | `cargo test --locked -p oic-crypto-provider-frost-ed25519 --test user_share` |
| ECDSA | `cargo test --release --locked -p oic-crypto-provider-cggmp24-secp256k1 --test user_share_ac -- --ignored --test-threads 2` (about 35 minutes; CI job "ECDSA user-share acceptance") |
| ECDSA-unit | `cargo test --locked -p oic-crypto-provider-cggmp24-secp256k1 --test user_share` |
| TAPROOT | `cargo test --locked -p oic-crypto-provider-frost-secp256k1-tr --test taproot` |
| TAPROOT-adapter | `cargo test --locked -p oic-adapter-bitcoin --test taproot` |
| TRAIT | `cargo test --locked -p oic-crypto-provider --test user_share` |
| COORD | `cargo test --locked -p oic-service-coordinator --test user_share` |
| COORD-ECDSA | `cargo test --locked -p oic-service-coordinator --test user_share_ecdsa` (about 2 minutes) |
| API | `cargo test --locked -p oic-service-api --test http_flow user_key` |
| NET | `cargo test --locked -p oic-service-signer-net --test network ac04` |
| NET-ECDSA | `cargo test --release --locked -p oic-service-signer-net --test network -- --ignored ac04_ecdsa` (CI job "ECDSA user-share acceptance") |
| NET-7 | `cargo test --locked -p oic-service-signer-net --test network ac04_user_plus_five_of_seven -- --ignored` (about 70 s; CI job "Topology qualification") |
| NODE | `cargo test --locked -p oic-service-node-runner users` |
| D2 | `cargo test --locked -p oic-service-signer-core --test finalized d2_refuses` |

## Trace

| AC | What ETO asks | Test (command) | Result |
|---|---|---|---|
| AC1 | Same share secret gives identical EVM, Solana, P2WPKH and P2TR addresses | `ac1_same_share_secret_yields_an_identical_solana_address`, and on the other Ed25519 chains `ac1_same_share_secret_yields_an_identical_aptos_address`, `ac1_same_share_secret_yields_an_identical_sui_address`, `ac1_same_share_secret_yields_an_identical_xrpl_address` (FROST); `ac01_same_share_secret_gives_identical_evm_and_p2wpkh_addresses` (ECDSA); `ac01_same_share_secret_gives_the_same_p2tr_address` (TAPROOT) | pass |
| AC2 | Hedged wallet signer refused; PRF or delegation offered | `ac2_hedged_wallet_signer_is_refused_and_prf_or_delegation_is_offered` (FROST) | pass |
| AC3 | Registration without a proof of knowledge rejected | `ac3_registration_without_a_proof_of_knowledge_is_rejected` (FROST); `user_key_enrollment_passkey_and_device_signing_over_http` (API: `POST /v1/users` refuses a forged proof and a rogue point with 403 before any validator registers); `users_registered_offline_are_loaded_by_every_core_at_start` (NODE: `oic-node register-user` refuses a forged proof); `ac03_registration_without_a_proof_of_knowledge_is_rejected` (TAPROOT) | pass |
| AC4 | User + 5-of-7 sign; Ed25519 `verify_strict` accepts | `ac4_user_plus_5_of_7_committee_sign_and_verify_strict_accepts` (FROST); `ac04_user_plus_five_of_seven_validators_sign_a_solana_transfer_in_process` (COORD); `ac04_user_plus_two_signer_core_processes_sign_for_the_user_address` (NET, user + 2-of-3 over real processes); `ac04_user_plus_five_of_seven_signer_core_processes_sign_for_the_user_address` (NET-7, user + 5-of-7 over seven signer-core processes); `user_key_enrollment_passkey_and_device_signing_over_http` (API, user + 2-of-3 through `POST /v1/intents/{id}/submit` with the user side on the device) | pass |
| AC28 | User + 5-of-7 sign a low-s EIP-155 tx recovering to the super wallet; a P2WPKH spend passes script verification | `ac28_user_plus_5_of_7_sign_an_eip155_transaction_recovering_to_the_super_wallet_address`, `ac28_user_plus_5_of_7_sign_a_p2wpkh_spend_that_passes_script_verification`, `validators_alone_cannot_produce_a_valid_p2wpkh_witness` (ECDSA); `ac04_ac28_user_plus_5_of_7_sign_a_p2tr_key_path_spend_that_passes_consensus_script_verification` (TAPROOT, libbitcoinconsensus 26.0 with `VERIFY_TAPROOT`); `p2tr_spend_matches_rust_bitcoin_and_passes_consensus_script_verification` (TAPROOT-adapter); `ac28_coordinator_signs_an_evm_transfer_from_the_user_address_with_two_of_three` (COORD-ECDSA); `ac04_ecdsa_user_plus_two_signer_core_processes_sign_for_the_user_evm_address` (NET-ECDSA, user + 2-of-3 over real processes) | pass |
| AC5 | No path signs without the user side | `validators_alone_cannot_sign_for_the_user` (FROST, ECDSA-unit); `ac05_coordinator_refuses_a_user_key_job_without_the_user_party`, `ac05_user_key_job_without_the_passkey_approval_aborts_before_issuance`, `ac05_signer_refuses_a_reserved_user_key_envelope_without_the_user_party` (COORD); `ac05_api_submit_never_signs_a_user_key_without_the_user_side`, `user_key_enrollment_passkey_and_device_signing_over_http` (API: no passkey assertion, or one over another statement, refused before release); `d2_refuses_a_super_wallet_user_key_open_even_after_a_finalized_release` (D2); `ac05_validators_alone_cannot_sign_a_p2tr_spend` (TAPROOT); `ac05_coordinator_refuses_an_ecdsa_user_key_job_without_the_user_party`, `ac05_signer_refuses_a_reserved_ecdsa_user_key_envelope_without_the_user_party`, `ac05_ecdsa_job_the_user_side_refuses_aborts_before_issuance` (COORD-ECDSA); `ac04_ecdsa_user_plus_two_signer_core_processes_sign_for_the_user_evm_address` (NET-ECDSA: signer-core refuses `Open` and `OpenUser` for the ECDSA user key) | pass |
| AC6 / AC26 | Reshare to 5-of-9 keeps addresses; old t shares + user share no longer sign; rotation offsets reshared | `ac6_ac26_reshare_to_5_of_9_keeps_addresses_and_old_shares_no_longer_sign`, `ac26_committee_change_reshares_into_sealed_state_that_survives_a_restart` (FROST); `ac06_ac26_reshare_to_5_of_9_keeps_addresses_reshares_offsets_and_retires_old_shares` (ECDSA); `ac06_ac26_reshare_to_5_of_9_keeps_the_p2tr_address_and_old_shares_no_longer_sign` (TAPROOT); `ac26_ecdsa_committee_change_reshares_into_sealed_state_that_survives_a_restart` (ECDSA-unit) | pass |
| AC7 | After rotation, old user share + quorum cannot sign | `ac7_after_rotation_the_old_user_share_and_the_quorum_cannot_sign` (FROST); `ac07_old_user_share_plus_quorum_cannot_sign_after_rotation`, `rotation_keeps_x_u_and_the_p2wpkh_address_byte_identical` (ECDSA); `ac07_old_user_share_plus_quorum_cannot_sign_after_rotation`, `rotation_keeps_x_u_and_the_p2tr_address_byte_identical` (TAPROOT) | pass |
| AC31 | First committed rotation wins; backup recovery canceled by the current user during the veto delay | `ac31_first_committed_rotation_wins_and_a_concurrent_second_is_refused`, `ac31_w_cancels_a_pending_backup_recovery_during_the_veto_delay`, `ac31_backup_recovery_waits_for_the_longer_delay_and_keeps_the_address`, `ac31_backup_delay_must_be_strictly_longer_than_the_primary_delay`, `ac31_backup_recovery_is_refused_without_the_backup_factors_proof` (FROST); `ac31_exit_authority_orders_the_primary_before_a_strictly_slower_backup` (TRAIT); `ac31_backup_recovery_keeps_the_p2tr_address_and_retires_the_lost_share` (TAPROOT) | pass |
| AC35 | Escrow recovery only after a cancelable delay; holder named in the wallet row | `ac35_escrow_recovery_waits_for_the_delay_and_the_user_can_cancel`, `ac35_escrow_recovery_is_refused_for_users_who_did_not_opt_in`, `ac35_escrow_consent_is_withdrawn_only_with_the_user_share`, `ac35_escrow_recovery_drops_a_rotation_the_retired_share_queued` (FROST); `ac35_escrow_recovery_keeps_the_p2tr_address_after_the_delay` (TAPROOT) | pass |
| AC20 | Signing-nonce record single-use; crash, restore or snapshot rollback never resurrects it | `ac20_per_user_state_survives_a_restart_sealed_at_rest`, `ac20_restored_older_user_state_is_refused`, `ac20_backup_pending_rotation_and_revoked_agent_survive_a_restart` (FROST); `ac20_restart_keeps_user_state_and_slot_claims_and_refuses_snapshot_rollback` (COORD); `ac20_ecdsa_per_user_state_survives_a_restart_sealed_at_rest`, `ac20_ecdsa_restored_older_user_state_is_refused` (ECDSA-unit); `ac20_ecdsa_restart_keeps_user_state_and_slot_claims_and_refuses_snapshot_rollback` (COORD-ECDSA) | pass |

Bitcoin exit (owner ruling): `exit_sweep_is_valid_only_after_the_24h_lock_time` (ECDSA) checks the pre-signed nLockTime sweep keeps P2WPKH.

Bitcoin Taproot (P2TR key path) runs on its own BIP340 network key; see [super-wallet-user-share.md, BIP340](super-wallet-user-share.md#bip340-bitcoin-taproot). Mainnet profiles are refused unless the operator turns `mainnet_enabled` on (test `network_profiles_bind_rust_bitcoins_genesis_hashes_and_mainnet_needs_mainnet_enabled`, TAPROOT-adapter). Live run (signet or testnet4): `cargo test --locked -p oic-crypto-provider-frost-secp256k1-tr --test taproot live_signet -- --ignored --nocapture`, then again with `OIC_SIGNET_UTXO=<txid>:<vout>:<sats>`. First live spend, user + 5-of-7 on testnet4 (2026-12-07): txid [`813aca3def8ca2431a653c1ad037814846c917e253a5ad097358427ac23a9c86`](https://mempool.space/testnet4/tx/813aca3def8ca2431a653c1ad037814846c917e253a5ad097358427ac23a9c86), a 64-byte key-path witness.

## Open items (not covered by a passing test)

- ECDSA (cggmp24) user side: its own aux info lives in memory only, and in networked signing its point-to-point messages pass through the coordinator, which can read them (cggmp24 asks for encrypted point-to-point channels). Signer-net does not run the per-user aux generation or reshare; the networked test enrolls offline. See `docs/super-wallet-ecdsa-user-share.md`, "What is still open".
- ECDSA user sessions have no passkey approval and no co-sign record (`CoSignRecord`); backup and escrow recovery (AC31, AC35) and agent capabilities are FROST only.
- ECDSA AC5 and AC20 tests use an EVM key, except `validators_alone_cannot_produce_a_valid_p2wpkh_witness` (ECDSA, AC5 at the crate level). No Bitcoin P2WPKH user session goes through the coordinator or signer-net, and no AC20 test seals a Bitcoin (`EcdsaSecp256k1Sha256dPrehashed`) user's state.
- cggmp24 per-user validator state is sealed with `oic-at-rest` and an external high-water mark; no HSM or SoftHSM test covers the cggmp24 provider.
- D2 refuses user keys on purpose: its sessions open only after a finalized Release, so a user's passkey approval would come after the point of possible issuance (see `docs/signer-network.md`, "Super wallet user keys in D2"). Supporting them needs the approval ordered into the finalized reservation.
- The `oic-node` topology runs three signers, so user + 5-of-7 over real processes runs in the signer-net harness (NET-7), not in `oic-node`. `oic-node register-user` needs the signers stopped.
- The API relays the user side to the device by polling and keeps pending steps in memory; they do not survive an API restart. Lifecycle routes (rotation and its cancel, backup and escrow recovery, agent changes) take sealed deals and emit `user.*` events; there is no push channel to the device yet.
- Network delegation is refused by the API (`UNSUPPORTED_CAPABILITY`): the API, the coordinator's FROST user driver and the signer require the user party in every session, and a delegated key refuses one, so a delegated user could not spend. The provider-level delegation stays tested (`network_delegation_is_opt_in`).
- No real HSM or Nitro hardware has been tested (SoftHSM only).
- A33 manual-recovery items: see `docs/share-refresh-and-repair.md`, "What is still open".
- Taproot user keys are not wired into the coordinator, signer-core or signer-net; the TAPROOT tests run at the provider boundary.
- Specialist review (Naman) pending.

## Owner decisions (2026-12-07)

- cggmp24 `insecure-assume-preimage-known`: allowed for its one use in `attribution.rs`, which checks partial signatures from public transcript data and holds no secret share. `insecure_assume_preimage_known_is_called_only_in_attribution` fails if another call site appears or `insecure-possible-presignature-reuse` is turned on.
- A revoked agent's share keeps its veto over backup and escrow recovery, because it is also `W`'s share; revocation only stops it signing and network-delegating. Test: `agent_capability_is_lowered_or_revoked_only_with_the_backup_factor`.
