# Super wallet keys on threshold ECDSA (cggmp24): findings

**Not audited; never use with real funds.** cggmp24 0.7.0 has no published
audit. Kudelski Security's report of 2023-09-21 covered cggmp21 at commit
`d2b8494a`, before cggmp21 0.1.0 and before every cggmp24 release. Nothing
below is a security claim about cggmp24 or about the constructions described.

This page records what an experiment found when the ETO "super wallet" key
structure (draft design: `ETO-RFC-universal-compute.md`, section "1. Super
wallet keys", not in this repository) was run on the secp256k1 ECDSA backend
`crates/crypto-provider-cggmp24-secp256k1`. Read it before you design the
ECDSA user share, plan the user's device, or plan a validator-set change.

## The key structure being tested

Per scheme, one user's key is

```text
X_u = A_u + X_net + tau_u*G
```

* `a_u` is the user's secret and `A_u = a_u*G`.
* `x_net` is the network key, shared t-of-n among validators; `X_net` is public.
* `tau_u` is a public per-user tweak.
* A signature needs the user **and** any t validators.
* Each scheme (secp256k1 ECDSA for EVM, secp256k1 ECDSA over sha256d for
  Bitcoin P2WPKH, Ed25519, BIP340) has its own network key. The provider
  enforces this for the two ECDSA schemes: `Cggmp24Secp256k1Provider::for_scheme`
  makes one instance per scheme, and an instance refuses keys, shares and
  payloads of the other scheme (test `bitcoin_sha256d_key_signs_and_stays_separate`).

## How the experiment was run

A scratch probe (kept outside the repository) used cggmp24 0.7.0 with the same
pins as the workspace (`backend-num-bigint`, `suite-secp256k1`,
`state-machine`, `SecurityLevel128`) and Rust 1.95.0. It:

1. ran cggmp24 threshold key generation for a 2-of-3 network key among
   validators V0, V1, V2;
2. built a user's `a_u` and `tau_u`;
3. composed an ad-hoc key share set for the user plus a pair of validators
   (next section), ran `aux_info_gen` for that set, completed the shares
   with `KeyShare::from_parts`, signed a 32-byte digest with cggmp24's
   interactive signing, and checked the result with `k256`
   `verify_prehash` under `X_u`.

All parties ran in one thread; each party's time inside its own state
machine was recorded separately. Times are wall-clock on one core of an Amp
orb (x86_64).

## 1. The ad-hoc additive set through `from_parts`

**Result: accepted.** There is no error to report.

For the user and validators `Q = {i, j}` (a t-subset), the probe built a
non-VSS (n-out-of-n) `IncompleteKeyShare` set with
`IncompleteKeyShare::from_parts((index, key_info, x))`:

| Party | Secret weight `x` | Public share |
|---|---|---|
| User | `a_u + tau_u` | `A_u + tau_u*G` |
| Validator `i` in `Q` | `lambda_i * x_i` | `lambda_i * X_i` |

`lambda_i` is validator `i`'s Lagrange coefficient at zero over `Q`, computed
from the network key's VSS evaluation points (`vss_setup.I`). Every public
share is computable from public points, `shared_public_key` is `X_u`, and
`vss_setup` is `None`, so cggmp24 treats the set as 3-of-3.

`from_parts` accepted every party's share, aux generation and signing ran,
and `k256` accepted the signature under `X_u` for user + {V0, V2} and
user + {V0, V1}.

What this does **not** show: that the composition keeps cggmp24's
properties. It is new usage outside the analysis of the CGGMP24 paper and
needs specialist review by Naman together with the exact cggmp24 release.
The provider now builds this set for every user signature
([the ECDSA user share](super-wallet-ecdsa-user-share.md)).

## 2. Paillier and ring-Pedersen aux info per party

### What each party runs

`cggmp24::aux_info_gen(eid, i, n, primes)` per party:

* **Input:** four 1536-bit safe primes (`PregeneratedPrimes<SecurityLevel128>`),
  generated ahead of time with `PregeneratedPrimes::generate`.
* **Output it builds:** a 3072-bit Paillier modulus `N_i = p*q` and
  ring-Pedersen parameters `(N_hat_i, s, t)` from the other two primes.
* **Proofs:** `pi_prm` (ring-Pedersen parameters), `pi_mod` (Paillier-Blum
  modulus), and `pi_fac` (no small factor), the last one per recipient,
  computed against the recipient's own ring-Pedersen parameters.
* **Result:** an `AuxInfo` holding this party's `p`, `q` and every party's
  public `N_j` and Pedersen parameters, in party order.

### Reuse across users: no

An `AuxInfo` is bound to one ordered party set: it carries the other
parties' public values, and the `pi_fac` proofs were made for those
recipients. Each user forms a different set (a different user party), so a
user's aux record cannot be reused for another user.

`KeyShare::from_parts` does **not** catch this misuse. The probe combined
user 2's key share with user 1's aux record and `from_parts` accepted it: its
consistency check only compares `N_i` with `p*q` and the vector lengths. Any
code that assembles key shares must track which aux run belongs to which set.

The cggmp21 / cggmp24 README says the CGGMP24 paper assumes fresh aux data
per shared key, and that examination of the proof shows a **fixed group of
signers** may reuse aux data across keys. That note does not cover groups
that change from user to user.

### A pattern that worked

Run one aux generation per user over the user **and all n validators**,
then sign with any t validators by taking each party's `AuxInfo` restricted
to the chosen parties (keep its own `p`, `q`; take the chosen parties'
`N` and Pedersen entries in signing order; re-validate with `AuxInfo::validate`).
cggmp24's own t-of-n signing takes the same kind of subset internally.

| Run | Measured |
|---|---|
| Aux generation, user + 3 validators (4 parties) | 14.6–15.9 s per party |
| Signing, user + {V0, V2} on the subset | 2.2–2.7 s per party; `k256` accepts |
| Signing, user + {V1, V2} on the subset | 2.3–2.5 s per party; `k256` accepts |

### Validators reusing their primes across users: unproven

The probe let validator V0 use the same primes (the same Paillier `N`) in
the aux runs of two different users. Both runs and both signatures worked.
This is a functional result only: the README's reuse note covers a fixed
group, so whether a validator may safely reuse its Paillier key across
different groups is an open question for review.

## 3. What the user's device runs, and how long it takes

The device must run three things:

1. **Prime generation**, once per scheme and ahead of time: 4 safe primes of
   1536 bits.
2. **`aux_info_gen`** with the validators, once per party set (see section 2).
3. **Signing:** cggmp24's interactive protocol (rounds 1a, 1b, reliability
   check, 2, 3, 4) for every signature.

cggmp24 with the `num-bigint` backend compiles for `wasm32-unknown-unknown`
(module size 1.23 MB, release build, no `wasm-opt`). The WebAssembly run used
Node 26 (V8), not a browser; a browser on a phone may be slower.

| Step (user's party) | Native, release build | WebAssembly in Node 26 |
|---|---|---|
| One set of 4 safe primes | 15–68 s, about 40 s typical (5 sets on the orb; an earlier run on another machine took 47–99 s) | 102 s (1 set) |
| `aux_info_gen`, 3 parties | 10.8–14.3 s | 73 s |
| `aux_info_gen`, 4 parties | 15.1 s | not measured |
| Signing, 3 parties | 2.1–2.8 s | 22 s |

Prime generation time varies widely because it searches for safe primes at
random. In WebAssembly the signature from the run was accepted by `k256`
under `X_u`.

## 4. Moving `x_net` to a new validator set without changing `X_net` (implemented for review, not declared)

cggmp24 0.7.0 has no key refresh or resharing: its `key_refresh` module only
regenerates aux info. RFC 0001 §6.1 and §7.4 allow refresh or resharing only
through a reviewed backend protocol, so the construction below is **a design
for review** by Naman. It is now implemented in
`crates/crypto-provider-cggmp24-secp256k1/src/user_share.rs`
(`reshare_deal`, `reshare_start`, `run_reshare`) so that the super wallet
user share survives a committee change. The reshare also carries each
user's rotation offset. Test
`ac06_ac26_reshare_to_5_of_9_keeps_addresses_reshares_offsets_and_retires_old_shares`
reshares a 5-of-7 key to 5-of-9. The cggmp24 provider does not declare
`supports_refresh` (only FROST Ed25519 does, see
`docs/share-refresh-and-repair.md`), and the validator-only signing path
does not use the reshare.

### The prototype

Old committee: any t validators `Q` holding `x_i` with public `X_i`. New
committee: `n'` members with evaluation points `y_k` and threshold `t'`.

1. Each dealer `i` in `Q` picks a random polynomial `f_i` of degree `t' - 1`
   with `f_i(0) = lambda_i * x_i`, and publishes Feldman commitments
   `C_i,m = coef_m(f_i) * G`.
2. Everyone checks `C_i,0 == lambda_i * X_i`. This binds each dealer to its
   old public share, so a dealer cannot change `X_net`.
3. Each dealer sends `f_i(y_k)` to new member `k` over an encrypted,
   authenticated channel. Member `k` checks
   `f_i(y_k) * G == sum_m C_i,m * y_k^m` for every dealer.
4. Member `k`'s new share is `x'_k = sum_i f_i(y_k)`; its public share is
   `sum_i sum_m C_i,m * y_k^m`, computable by anyone.
5. `X_net = sum_i C_i,0` is unchanged. The new shares are installed as a VSS
   `IncompleteKeyShare` with `vss_setup = Some(VssSetup { min_signers: t', I })`.

### What the prototype showed

* A dealer that dealt `lambda_i * x_i + 1` was caught at step 2.
* Resharing from {V0, V2} to a new 2-of-3 committee {W0, W1, W2} took 3.7 ms
  of computation; `X_net` was unchanged and `from_parts` accepted the new
  shares.
* The user's address did not change: `X_u` computed with the new committee
  equals the old one, and user + {W0, W1} signed (after a new aux run) with
  `k256` accepting the signature.

### Costs and risks to weigh in review

* Every user needs a new aux run with the new validators.
* Departed validators keep old shares that stay valid while `X_net` is
  unchanged: the probe composed a valid ad-hoc key from departed V1, V2 and
  the user. Resharing therefore requires departed validators to erase their
  shares; that cannot be enforced cryptographically.
* The prototype and the implementation have no complaint round, no
  protection against a dealer that sends inconsistent shares to different
  members beyond each member's own Feldman check, and no agreement step on
  the set of accepted dealers.

## 5. Related keys under ECDSA (found in review; the tweak now commits to the point)

`X_u = A_u + X_net + tau_u*G`, and the user knows `w_u = a_u + tau_u`. ECDSA
does not hash the public key into the signature. So one pair `(r, s)` is a
valid signature under every key `Q + d*G` for a matching digest: if `(r, s)`
is valid under `Q` on `z`, it is valid under `Q + d*G` on `z - r*d`.

Two results follow. The tests are in `crates/user-share/src/secp256k1.rs`.

### 5.1 A registrant who picks `a_u` after it sees a signature (fixed)

The first version of the tweak was `tau_u = H_c("SW/tweak/v1" || c || root_id)`.
The proof of knowledge at registration shows only that the registrant knows
`a_u`. It does not show that `a_u` came from a share secret. A user with one
co-signed signature `(r, s)` on `z_v` from a wallet `v` picked any digest
`z_u` and then registered a second wallet `u` with

```text
a_u = a_v + tau_v - tau_u + (z_v - z_u) / r
```

The user knew every term, so the proof was honest and the registration was
accepted. The old `(r, s)` was then valid under `X_u` on `z_u`. A signature
under `X_net` gave the same result with `a_v + tau_v` replaced by 0.

The digest of an EVM transaction, and the digest of an EIP-7702
authorization, do not commit to the sender. So the user alone held one valid
transaction, or one delegation of the account's code, from `X_u`. That broke
"the user alone cannot sign" for EVM. The BIP-143 digest of a P2WPKH input
commits to the hash of the key, and the Ed25519 challenge of the FROST
backend commits to `X_u`, so Bitcoin segwit v0 and Ed25519 were not affected.

**Fix: the tweak commits to the point.**

```text
tau_u = H_c("SW/tweak/v2" || "secp256k1" || root_id || A_u)
```

`A_u` is the 33-byte point of the first registration, and the tweak is fixed
then. Now `w_u = a_u + H(.., a_u*G)`, and a registrant cannot make `w_u` hit
a chosen value. A rotation keeps `X_u`: the validators hold the difference
between the first point and the current one, so the first point is the
current point plus the constant term of the addend commitment
(`UserKeyView::first_user_point`), and `tau_u` does not change. BIP-32 and
BIP-341 hash the key into their additive tweaks for the same reason.

Test `an_earlier_signature_is_not_valid_under_a_later_account_key_on_a_chosen_digest`
runs the forgery twice: it succeeds under the version 1 tweak and fails
under the tweak that `account_key` uses.

The FROST Ed25519 backend keeps `SW/tweak/v1`. Its signature challenge
hashes `X_u`, so a signature under one key is not valid under another.

### 5.2 `X_u` and `X_net` (a rule for verifiers and validators)

A signature under `X_u` on `z` is one under `X_net` on `z + r*w_u`, and a
signature under `X_net` on `z'` is one under `X_u` on `z' - r*w_u`. The user
computes both digests with no validator (test
`a_signature_under_the_account_key_is_one_under_the_network_key_on_a_shifted_digest`).
Nobody knows a message that hashes to the shifted digest, and after 5.1 the
user cannot choose `w_u`. The rule that keeps this harmless is:

* `X_net` never authorizes anything on a raw 32-byte digest.
* Validators never sign a caller's raw digest under `X_net` alone.

Both lines are enforced for a network key with a registered user. The
cggmp24 provider refuses `start_signing_session` for a key that has a user
on that instance (test
`a_network_key_with_registered_users_refuses_a_validator_only_session`), and
the `Signer` refuses an envelope for a network key whose user key it has
loaded (test `signer_refuses_a_network_key_envelope_once_a_user_key_is_loaded`
in `services/coordinator/tests/user_share.rs`). Network-owned funds use a
separate key.

What the guard does not do:

* It stops honest software that routes a job to the wrong key. It does not
  stop `t` validators that collude: they hold `x_net` and can sign under
  `X_net` with any software. They still cannot move the signature to `X_u`,
  because they do not know `w_u`.
* It reads the registrations that the instance holds. A provider opened with
  `Cggmp24Secp256k1Provider::with_user_state` reloads them from its sealed
  state file, so it refuses again at once after a restart (test
  `ac20_ecdsa_per_user_state_survives_a_restart_sealed_at_rest`). Without
  that file the records are in memory only, and a restarted validator does
  not refuse until its users are registered again.
* A validator-only session that started before the first registration
  runs to its end.

## Still open

* **ECDSA user share in the provider: implemented, not audited.**
  `start_user_signing_session` now works for both secp256k1 schemes, with
  the per-user aux run of section 2, rotation and resharing. See
  [the ECDSA user share](super-wallet-ecdsa-user-share.md) for how to use
  it, its tests, and what still differs from FROST.
* **One registration format.** The provider takes the share `a_u`, the
  public tweak and the proof of knowledge from `oic_user_share::secp256k1`,
  which links no signing backend: the curve id `secp256k1` for both ECDSA
  schemes, and a 64-byte proof `c || s` under the tag
  `SW/pok/secp256k1/v1`. This is the format that ETO's consensus checks
  pin, so a registration that ETO records is the one that
  `Cggmp24Secp256k1Provider::register_user` accepts. A user has one share
  and one point for both schemes. Before this change the provider used one
  curve id for each scheme and a 65-byte proof `R || s`.
* **Related keys (section 5).** The tweak now commits to the registered
  point, which stops the forgery of section 5.1. This fix has had no
  specialist review. A network key with a registered user no longer signs
  alone (section 5.2).
* **Identifiable abort (narrowed, gap 0001-15).** cggmp24 0.7.0 does not
  implement it. The provider now signs every round message and partial
  signature with the sender's Ed25519 identity key and names the sender of
  a bad partial signature (checked alone against its signed round-3
  values, `attribution::partial_signature_culprits`) and of a message whose
  proof cggmp24 rejects. User-party sessions get the same attribution: the
  user signs with its own identity key, and a bad partial from the user or
  a validator is named (test
  `a_bad_partial_signature_in_a_user_session_names_exactly_its_sender`).
  Still unattributed: a round-3 `delta_j` or `S_j` inconsistent with the
  sender's secrets ("Delta != G * delta"), which needs the CGGMP paper's
  extra proofs. Not audited; never use with real funds.
* **Review by Naman** of the ad-hoc composition (section 1), validator prime
  reuse across groups (section 2), and the resharing design and code
  (section 4).
