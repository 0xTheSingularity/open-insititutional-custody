# Super wallet user share (FROST Ed25519)

> **Not audited; never use with real funds.** The ad-hoc FROST key packages
> used here are new usage of FROST, outside the RFC 9591 analysis. A
> specialist cryptography review of this code, and of the exact
> `frost-ed25519` release, comes before any funded use.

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
sign without `t` validators. This document covers FROST Ed25519 (Solana).
Threshold ECDSA is being added in another thread and reuses the same user
party and per-user key id. BIP340 is out of scope.

The design input is ETO's draft RFC, section "1. Super wallet keys". That
draft is not approved, and it is not part of this repository.

## How to use it

The full flow runs in
[`crates/crypto-provider-frost-ed25519/tests/user_share.rs`](../crates/crypto-provider-frost-ed25519/tests/user_share.rs).

1. **Network key.** The validators run the existing DKG (`run_dkg`, or
   `dkg_part1..3`). Each validator then calls `set_identity_key(seed)`, and
   calls `set_peer_identity(peer, key)` for every peer.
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
      `start_user_signing_session(session, net_key_id, payload, validators + [user.participant], &UserParty::new(user_key, slot), ledger, generation)`.
   2. The user calls `start_session(session, payload, validators, slot, approval)`.
   3. Every party's round-1 message goes to every other party.
   4. The coordinator calls
      `build_signing_package(user_round1_commitments(..) for each, message)`
      and sends round 2 to every party.
   5. Each party returns its share.
   6. `aggregate` on a validator, or on the user, returns a standard Ed25519
      signature under `X_u`. It is checked with `verify_strict`.
   7. `CoSignRecord::collect(..)` followed by `.verify(roster, package)`
      names the validators that took part.
6. **Rotation from W to W2.** Call
   `old.rotation_deal(&new, &view, rng)`. Every validator calls
   `accept_user_deal(net_key_id, &deal.public, &deal.shares[me])`. The user
   then builds a new signer from `new` and the returned view. The address
   stays the same.
7. **Committee change.** Each of at least `t` old validators calls
   `reshare_deal(net, dealers, new_committee, t')`. Each new member calls
   `reshare_receive(ceremony, old_descriptor, old_public_package, &deals)`.
   Departing validators call `erase_key(net)`. Users fetch a fresh view with
   `user_view`.

## What landed, requirement by requirement

| # | Requirement | Where | Shown by test |
|---|---|---|---|
| 1 | Share secret: wallet signature asked twice, or passkey PRF with salt `H("SW/prf/v1" \|\| root_id)` | `oic_crypto_provider::{ShareSecret, prf_salt, enrollment_message}`, `user_share::share_secret_from_ed25519_wallet` | `share_secret_sources_and_derivation`, `wallet_share_secret_refuses_differing_or_empty_signatures`, `enrollment_message_is_deterministic_eip4361_and_refuses_injection` |
| 2 | Derivation of `a_u`, `tau_u`, `root_id`, and `X_u = A_u + X_net + tau_u*G` | `RootId`, `UserShareKey::derive`, `FrostEd25519Provider::register_user` | `user_plus_any_three_of_five_validators_sign_for_the_user_address` (recomputes `X_u` independently), `root_id_and_prf_salt_match_an_independent_sha256` |
| 3 | Registration with a Schnorr proof of knowledge bound to `root_id`, the curve, and `SW/register/v1` | `UserShareKey::register`, `UserRegistration::verify` | `registration_refuses_rogue_points_and_foreign_proofs` (refuses the rogue point `Y - X_net - tau*G`) |
| 4 | Ad-hoc FROST, with `s'_j = w_j * (lambda'_j)^-1`, run by user + any t validators; neither side signs alone | `user_share::build_adhoc`, `FrostEd25519UserSigner` | all ten 3-of-5 subsets in `user_plus_any_three_of_five_validators_sign_for_the_user_address`; `validators_alone_cannot_sign_for_the_user`; `user_alone_cannot_sign` |
| 5 | `CryptoProvider` accepts a user party and a per-user key id; nonce records keyed by `(chain, account, nonce)`, also on the user side | trait change below; `NativeNonceSlot`; `InMemoryLedger`/`FileLedger::claim_native_nonce` | `second_payload_for_the_same_nonce_is_refused_on_both_sides`, `native_nonce_slot_binds_one_payload_and_survives_reopen` |
| 6 | Rotation `d = a_old - a_new`, shared t-of-n with commitments; old point refused; per-user state reshared when the committee changes | `UserShareKey::rotation_deal`, `accept_user_deal`, `reshare_deal`/`reshare_receive`, `erase_key` | `rotation_keeps_the_address_and_refuses_the_old_share`, `a_tampered_deal_share_or_commitment_is_refused`, `committee_change_reshares_network_and_per_user_state` |
| 7 | Recovery never lets the quorum, or the company plus the quorum, rebuild `a_u` | `check_recovery_factor`; validator ceremonies and resharing refuse `sw-user:` participants | `recovery_never_lets_the_quorum_rebuild_the_user_share`, `recovery_factors_the_quorum_could_rebuild_are_refused` |
| 8 | Attributable co-signing: each validator signs its own commitment | round-1 attestation with an Ed25519 identity key; `CoSignRecord` | `co_sign_record_names_each_validator_and_refuses_forgery` |
| 9 | Delegation: capped agent capability; network delegation only by opt-in | `AgentCapability`, `grant_agent_capability`, `UserShareKey::network_delegation_deal` | `agent_capability_caps_sessions_and_networks`, `network_delegation_is_opt_in` |
| 10 | Passkey approval of the user-side session, checked with `oic-webauthn` | `PasskeyApprover`, `user_session_approval_hash` | `passkey_assertion_approves_the_user_side_session` (real P-256 assertions) |

## The trait change (exact, additive)

`oic-crypto-provider` gains a `user_share` module, re-exported at the crate
root. It holds `RootId`, `UserKeyId`, `NativeNonceSlot`, `UserParty`,
`ShareSecret`, `AgentCapability`, `RecoveryFactor`, and the helper
functions. The crate also gains two trait methods. Both have defaults that
refuse, so existing implementors compile unchanged:

```rust
// OneTimeStateLedger
fn claim_native_nonce(&self, slot: &NativeNonceSlot, message_hash: Hash32) -> OicResult<()>;
// default: Err(UnsupportedCapability)

// CryptoProvider
fn start_user_signing_session(
    &self,
    session_id: &SigningSessionId,
    key_id: &KeyId,                 // the network key (x_net)
    payload: &NativeSigningPayload, // required_key_id == user.key.key_id()
    participants: &[ParticipantId], // validators + user.participant
    user: &UserParty,               // { participant, key: UserKeyId { root_id, scheme }, nonce_slot }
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
cargo test -p oic-crypto-provider-frost-ed25519 --test user_share   # about 60 s unoptimized
cargo clippy -p oic-crypto-provider -p oic-one-time-state-ledger -p oic-crypto-provider-frost-ed25519 --all-targets
```

The tests are:

- `crates/crypto-provider/tests/user_share.rs`: 9 tests plus 2 doctests.
- `crates/one-time-state-ledger/tests/ledger.rs`:
  `native_nonce_slot_binds_one_payload_and_survives_reopen`.
- `crates/crypto-provider-frost-ed25519/tests/user_share.rs`: 14 end-to-end
  tests.

They check signatures with `ed25519-dalek` `verify_strict`. They recompute
`a_u`, `tau_u`, `root_id`, and `X_u` with `sha2` and `curve25519-dalek`,
independently of the code under test.

Three mutations of the code were each caught by a test:

- Signing with `lambda'` instead of its inverse.
- Validators skipping the nonce claim.
- Validators skipping the attestation check.

## What is still open

- **Specialist cryptography review**, before any funded use. It must cover
  the ad-hoc packages, resharing of per-user addends, and `frost-ed25519`
  2.2.0.
- **FROST version.** This uses `frost-ed25519` 2.2.0, which OIC pins. ETO's
  draft targets FROST 3.0. Only public 2.x APIs are used: `KeyPackage::new`,
  the two-argument `PublicKeyPackage::new`, `PublicKeyPackage::from_commitment`,
  `keys::split`, and `SecretShare::verify`. A port to 3.0 must recheck these.
- **ETO spike.** ETO's spike crate was a stub with no results and no report,
  so none of its evidence is reused. The byte encodings follow its design:
  length-prefixed `H_c` over SHA-512, and `root_id` with no length prefix.
- **Recovery after a lost factor.** Today recovery is a rotation to a backup
  share, which needs the current share to authorize and compute `d`.
  Recovery when `a_old` is lost needs a backup rotation dealt in advance at
  enrollment, activated by a proof from the backup factor. That is not built.
  Company escrow is refused outright, which is stricter than ETO's draft
  (opt-in with delay and notice). The owner must decide.
- **Persistence of per-user validator state.** The addend share, retired
  points, and agent caps live in memory only. The network share is sealed
  as before. A restarted validator loses rotated or delegated users until
  their state is sealed and reloaded.
- **Agent capability lifecycle.** A capability cannot be replaced, so the
  agent cannot raise its own cap. Revoking or lowering it needs a factor the
  agent does not hold, and that is not built. The cap persists across
  rotation.
- **Network delegation** cannot be undone, and rotating a delegated user is
  refused.
- **Fee bumps.** A different payload at the same nonce is refused, including
  a fee bump with new bytes. ETO's draft wants fee bumps of the same
  operation allowed, which needs an operation-level binding.
- **Transport and agreement.** Deals, reshare sub-shares, and round messages
  are passed in-process. Production needs encrypted point-to-point delivery
  of each share, and agreement among validators on the identical public
  deal, reshare deal, and user view. The user should fetch the view from
  several validators and compare them.
- **The user side does not check validators' identity attestations.** The
  coordinator's `CoSignRecord::verify` does, and so does each validator for
  its peers.
- **Departed validators.** `erase_key` clears memory. Sealed copies and
  former committees remain a risk, as ETO's draft states.
- **Not wired in.** `crates/signer`, `services/coordinator`, and
  `services/signer-net` do not call `start_user_signing_session` yet. There
  are no golden vectors for the derivations in `tests/golden-vectors`.
- **Share-to-stake mapping** and the record format for ETO attestations are
  ETO open question 6.
