# oic-adapter-sui

Sui chain adapter for Open Institutional Custody (RFC 0001 §8, §11.2). It implements
`oic_adapter_api::ChainAdapter` for one capability: a programmable transaction that splits an
amount of SUI off the gas coin and transfers it to one address, paid from address-owned SUI gas
coins of the sender and signed by one Ed25519 key. The adapter does no I/O and reads no clock. Its
BCS codec is hand-written; `sui-sdk-types` and `bcs` appear only as dev-dependencies in the
differential tests.

## How to enrol and use it

1. Create the profile:

   ```rust
   use oic_adapter_sui::{SuiNetworkBinding, ADAPTER_ID, VERSION_TRANSACTION_DATA_V1};
   use oic_domain_types::Bytes;
   let genesis_checkpoint_digest = [0u8; 32];
   let binding = SuiNetworkBinding { chain_identifier: Bytes(genesis_checkpoint_digest.to_vec()), max_expiration_epochs: 2 };
   // ChainProfile { adapter_id: ADAPTER_ID, network_binding: binding.to_profile_bytes()?,
   //   accepted_versions: vec![VERSION_TRANSACTION_DATA_V1.into()], finality_commitment: "finalized", .. }
   ```

2. Register a key descriptor with scheme `Ed25519Pure` and a 32-byte key. The wallet address is
   the 32 bytes `derive_address` returns (`BLAKE2b-256(0x00 || key)`).
3. Supply evidence items (see `src/evidence.rs`): `chain_identifier`, `epoch`,
   `reference_gas_price`, `gas_budget`, and `object:<0xid>` for each SUI coin of the wallet; for
   lifecycle, `tx:<base58 digest>` and `signed_tx:<candidate_id>:<rev>`.
4. `build_candidate` returns `native_unsigned_bytes` = BCS `TransactionData::V1`. There is one
   payload, the 32-byte intent digest `BLAKE2b-256([0,0,0] || bcs)`, under context
   `sui-intent-transaction-data-v0`; the key signs it as an Ed25519 message.
5. `assemble_signed_transaction` returns the BCS of `(TransactionData, [0x00 || sig || key])`
   (the `sui_sdk_types::SignedTransaction` encoding), and `chain_tx_id` is the base58
   `BLAKE2b-256("TransactionData::" || bcs)`.

## What it refuses (A28)

| Attack | Result |
|---|---|
| Gas coin version or digest differs from `object:` evidence (stale object) | `ResourceConflict` |
| Gas coin missing from evidence | `StaleEvidence` |
| Same gas coin twice | `ResourceConflict` |
| Any object input, `MoveCall`, `Publish`, `Upgrade`, `MakeMoveVector`, shared or receiving input | `UnsupportedCapability` |
| `GasData.owner` other than the sender (sponsor / altered gas owner) | `ScopeMismatch` |
| Gas coin owned by another address | `ScopeMismatch` |
| Gas price below the reference price, missing or too-distant expiration | `UnverifiableTransaction` |
| Budget above the intent's maximum fee, or coins cannot cover amount + budget | `BudgetExceeded` |

Every gas coin version is claimed as `NativeResource::SuiObject`, so the authority refuses a
second operation family that spends the same coin version.

## Verify

```sh
cargo test -p oic-adapter-sui
cargo +1.95.0 clippy -p oic-adapter-sui --all-targets
```
