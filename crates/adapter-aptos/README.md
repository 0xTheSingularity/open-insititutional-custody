# oic-adapter-aptos

Aptos chain adapter for Open Institutional Custody (RFC 0001 §8, §11.2). It implements
`oic_adapter_api::ChainAdapter` for one capability: a `RawTransaction` whose payload is
`0x1::aptos_account::transfer(recipient, amount)` (native APT), sent and paid for by one account and
signed by that account's single Ed25519 key. The adapter does no I/O and reads no clock. Its BCS
codec is hand-written. `tests/differential.rs` compares it with bytes pinned from `aptos-sdk
=0.8.1`, and `reference/` is a standalone crate that re-derives those bytes with aptos-sdk and
runs a random-transaction differential. It is outside the workspace because aptos-sdk forces
`serde_json/preserve_order`, which would change JSON key order in every workspace crate.

## How to enrol and use it

1. Create the profile:

   ```rust
   use oic_adapter_aptos::{AptosNetworkBinding, ADAPTER_ID, VERSION_RAW_TRANSACTION};
   let binding = AptosNetworkBinding { chain_id: 2, max_expiration_secs: 600 };
   // ChainProfile { adapter_id: ADAPTER_ID, network_binding: binding.to_profile_bytes()?,
   //   accepted_versions: vec![VERSION_RAW_TRANSACTION.into()], finality_commitment: "finalized", .. }
   ```

2. Register a key descriptor with scheme `Ed25519Pure` and a 32-byte key. The wallet address is
   the 32 bytes `derive_address` returns (`SHA3-256(key || 0x00)`).
3. Supply evidence items (see `src/evidence.rs`): `chain_id`, `ledger_timestamp`,
   `account:<0xaddr>` (sequence number and authentication key), `gas_unit_price`,
   `max_gas_amount`; for lifecycle, `tx:<0xhash>` and `signed_tx:<candidate_id>:<rev>`.
4. `build_candidate` returns `native_unsigned_bytes` = BCS `RawTransaction`. There is one payload,
   the signing message `SHA3-256("APTOS::RawTransaction") || bcs`, under context
   `aptos-raw-transaction`; the key signs it as an Ed25519 message.
5. `assemble_signed_transaction` returns the BCS `SignedTransaction` with a single Ed25519
   authenticator (submit it as `application/x.aptos.signed_transaction+bcs`); `chain_tx_id` is the
   `0x` hex `SHA3-256(SHA3-256("APTOS::Transaction") || 0x00 || bcs)`.

## What it refuses (A29)

| Attack | Result |
|---|---|
| Fee-payer signing message, or `FeePayer` authenticator | does not decode / `UnsupportedCapability` |
| `MultiAgent`, `MultiEd25519`, `SingleSender` authenticator | `UnsupportedCapability` |
| Another sender, or the account's authentication key rotated | `ScopeMismatch` |
| Authenticator key or signature from another key | `InvalidSignature` |
| Expiration at or before the ledger timestamp | `StaleEvidence` |
| Expiration more than `max_expiration_secs` past the ledger timestamp | `UnverifiableTransaction` |
| `chain_id` differs from the profile binding or the evidence | `ScopeMismatch` |
| Any entry function other than `0x1::aptos_account::transfer`, scripts, multisig, type arguments | `UnsupportedCapability` |

The sequence number is claimed as `NativeResource::AptosSequence`.

## Verify

```sh
cargo test -p oic-adapter-aptos
cargo +1.95.0 clippy -p oic-adapter-aptos --all-targets
cargo +1.95.0 test --manifest-path crates/adapter-aptos/reference/Cargo.toml
```
