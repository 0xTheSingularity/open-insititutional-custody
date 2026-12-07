# oic-adapter-cosmos

Cosmos SDK chain adapter for Open Institutional Custody (RFC 0001 §8, §11.2). It implements
`oic_adapter_api::ChainAdapter` for one capability: a single `x/bank` `MsgSend` of the profile's
native denom, signed with `SIGN_MODE_DIRECT` by one secp256k1 account key. The adapter does no I/O
and reads no clock. Its protobuf, bech32 and `SignDoc` code is hand-written; reference libraries
appear only as dev-dependencies in the differential tests.

## How to enrol and use it

1. Create the profile:

   ```rust
   use oic_adapter_cosmos::{CosmosNetworkBinding, ADAPTER_ID, VERSION_SIGN_MODE_DIRECT};
   let binding = CosmosNetworkBinding {
       chain_id: "cosmoshub-4".into(),
       bech32_prefix: "cosmos".into(),
       native_denom: "uatom".into(),
       max_timeout_blocks: 100,
   };
   // ChainProfile { adapter_id: ADAPTER_ID, network_binding: binding.to_profile_bytes()?,
   //   accepted_versions: vec![VERSION_SIGN_MODE_DIRECT.into()], finality_commitment: "finalized", .. }
   ```

2. Register a key descriptor with scheme `EcdsaSecp256k1Sha256Prehashed` and a 33-byte compressed
   public key. The wallet address is the 20 bytes that `derive_address` returns
   (`RIPEMD160(SHA256(key))`).
3. Supply evidence items (see `src/evidence.rs`): `chain_id`, `account:<bech32>`, `gas_limit`,
   `fee_amount`; for lifecycle, `tx:<HASH>` and `signed_tx:<candidate_id>:<rev>`.
4. `build_candidate` returns `native_unsigned_bytes` = protobuf `SignDoc`. There is one payload,
   `SHA256(SignDoc)`, under context `cosmos-sign-mode-direct`.
5. The signer returns a 64-byte low-s `r || s`. `assemble_signed_transaction` produces `TxRaw`,
   and `chain_tx_id` is the uppercase hex `SHA256(TxRaw)`.

## Manifest

| Field | Value |
|---|---|
| `signing_schemes` | `EcdsaSecp256k1Sha256Prehashed` only |
| `accepted_transaction_versions` | `sign_mode_direct` |
| `supported_operations` | exactly one `/cosmos.bank.v1beta1.MsgSend` with exactly one coin of the native denom |
| replay protection | the signature commits to body, auth info (sequence), `chain_id`, and `account_number` |
| expiry | `timeout_height` is required. It must be above the evidence height and at most `max_timeout_blocks` past it, and it becomes `expires_at_height` |
| resource lock | `CosmosSequence{network_id, account, sequence}` |
| fee | the single `Fee.amount` coin, charged in full. The payer is empty or the sender; a granter is unsupported |

## Rejected (A27 and the rest of §11.2)

The verifier checks every message's `type_url` before counting the messages. Any message other
than `MsgSend` anywhere in the batch rejects the whole candidate with `UnsupportedCapability` and
names the type. This covers authz `MsgExec`/`MsgGrant`, feegrant, staking, governance, IBC,
CosmWasm, and unknown types. The verifier also rejects:

* a second `MsgSend`
* a memo
* more than one signer, a multisig `ModeInfo.multi`, or a sign mode other than direct
* `Fee.granter`, or a `Fee.payer` other than the sender
* `AuthInfo.tip`
* `TxBody.unordered`, `timeout_timestamp`, and extension options
* a denom other than the profile's native denom (`ScopeMismatch`)

The protobuf codec is strict. It accepts only wire types 0 and 2. Every decoder re-encodes its input and rejects bytes
that differ, so unknown, duplicate, out-of-order, or default-valued fields and non-minimal varints
all fail. Bech32 parsing accepts only lowercase BIP-173 with the profile's prefix; bech32m is rejected.

## Lifecycle

* `observe`: the result is `Committed` → `Included`. It becomes `Finalized` once the evidence is `finalized` and
  `finality_depth` blocks past inclusion. A non-zero ABCI code is reported as `execution_success = false`.
* `prove_invalidation`: returns `Definitive` only on finalized evidence, with every family candidate's signed
  bytes present and verified, and no family transaction committed with code 0. Each candidate must
  also be either committed-and-failed or absent with its sequence consumed or its `timeout_height`
  passed. Every other case is `Unknown`.

## The exit (module `exit`, outside the adapter)

**Not audited; never use with real funds.** The `exit` module builds the
pre-signed user exit of a super wallet on a Cosmos SDK chain. It is a
separate API, not an adapter operation, so the rejections above still hold
for every candidate.

| Transaction | Signer | Messages | `timeout_height` |
|---|---|---|---|
| `ExitGrant` | the wallet key | authz `MsgGrant` of `GenericAuthorization{MsgSend}` to the exit address, then a `MsgSend` fee float to that address | none |
| `ExitSweep` | the user's exit key | authz `MsgExec` of one `MsgSend` from the wallet | the user's choice |

* `ExitGrant::check_sign_doc` is the check a signer runs before it signs:
  the bytes must be the exit grant of the given parameters, byte for byte.
* `read_exit_grant` is the check the user runs on the opened bytes: shape,
  no `timeout_height`, and the wallet key's signature.
* A later transaction of the wallet at the same sequence cancels the exit
  grant. The time lock, the order of re-signing and keep-alive transactions
  are the caller's work.
* `Grant.expiration`: leave it unset on Cosmos SDK 0.46 and later. On SDK
  0.45 an unset value reads as expired, so set one far ahead there.

## Tests

```text
cargo test -p oic-adapter-cosmos
```

* `tests/exit.rs`: the exit grant and the sweep match `cosmos-sdk-proto`
  byte for byte, the grant has no timeout, the adapter still refuses it
  (A27), `check_sign_doc` refuses every other grantee, sequence, chain, fee,
  float, expiration, message or field, and the signatures must be low-s and
  from the right key.

* `tests/adapter.rs`:
  * `a27_unknown_message_or_authz_hidden_in_batch_rejects_whole_candidate`
  * recipient, amount, denom, and fee substitution
  * chain id, account number, sequence, timeout, and signer key binding
  * low-s signature enforcement and forged `TxRaw`
  * observe and prove_invalidation
  * a proptest that decoders never panic and round-trip
* `tests/differential.rs`:
  * built candidates match `cosmos-sdk-proto =0.27.0` / `prost =0.13.5` byte for byte, and random `SignDoc`s
    cross-decode on both sides (64 cases)
  * addresses match `bech32 =0.11.0`
