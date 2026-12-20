# oic-adapter-evm

EVM chain adapter for Open Institutional Custody (RFC 0001 §8, §9). It implements
`oic_adapter_api::ChainAdapter` with no I/O, no clock, and no alloy/ethers code in
production. All chain state comes in through `EvidenceBundle` items.

## Capability manifest

| Field | Value |
|---|---|
| `adapter_id` | `evm` |
| `adapter_version` | crate version (`ADAPTER_VERSION`) |
| `verifier_build_hash` | `SHA256(VERIFIER_BUILD_ID)`, where `VERIFIER_BUILD_ID` includes the crate version |
| `signing_schemes` | `EcdsaSecp256k1Keccak256Prehashed` only |
| `accepted_transaction_versions` | `eip1559-type2`, `eip155-legacy`. A profile must list each version it enables. An unknown string in a profile fails closed. |
| `supported_operations` | native transfer; ERC-20 `transfer(address,uint256)` |
| `supported_asset_standards` | native; ERC-20 instances registered as `AssetKind::Erc20{contract}` with `behavior = Standard` |
| replay protection | chain id in the signing digest. `profile.network_binding` is the canonical `EvmNetworkBinding { chain_id, genesis_hash, fee_model }` built with `network_binding(..)`; evidence `chain_id` and `genesis_hash` must match it in `identify_network`, build and verify (`ScopeMismatch` otherwise). Uniqueness per `(sender, nonce)` |
| expiry | none. EOA transactions do not expire on chain. `validity_constraints` returns `expires_at_height: None`. |
| resource locks | `NativeResource::EvmNonce{network_id, sender, nonce}`; the nonce must be ≥ evidence `nonce:<sender>` |
| fee accounting | worst-case fee = `gas_limit * max_fee_per_gas` (legacy: `gas_price`), computed with checked `u128`. The builder sets `max_fee_per_gas = 2*base_fee + priority_fee` and `gas_limit = gas_limit_for_estimate(evidence estimate)` (estimate + 20%). Under `EvmFeeModel::OpStack` the worst case adds `l1_data_fee_cap`, a bound on the L1 data fee at twice the evidence L1 prices; that fee has no on-chain cap, and the Isthmus operator fee is not modelled. |
| replacement | a replacement shares `(sender, nonce)`. Exposure is retained until the nonce is consumed under profile finality. A submitted replacement never counts as proof of invalidation. |

### Transaction versions

* **EIP-1559 type 2**: build, decode, verify, assemble, and verify-signed. The signing payload is
  `keccak256(0x02 || rlp([chain_id, nonce, max_priority_fee, max_fee, gas_limit, to, value, data, access_list]))`
  with context `evm-type2-eip1559`.
* **EIP-155 legacy**: decode, verify, assemble, and verify-signed, only when the profile lists
  `eip155-legacy`. The signing context is `evm-legacy-eip155`. **Building legacy transactions is not supported.**

## Denied (returns `UnsupportedCapability` unless noted)

* EIP-2930 (0x01), EIP-4844 (0x03), EIP-7702 (0x04), and unknown EIP-2718 types (0x00, 0x05–0x7f)
* pre-EIP-155 legacy transactions (6 fields, or v = 27/28)
* contract creation (empty `to`)
* a non-empty access list
* any calldata other than ERC-20 `transfer`. The reason names the selector when it is known: `approve`,
  `transferFrom`, EIP-2612/DAI `permit`, `increase/decreaseAllowance`, `setApprovalForAll`,
  Permit2, `multicall`/`aggregate`, Safe `execTransaction`, account `execute`/`executeBatch`, and ERC-4337 `handleOps`
* ERC-20 transfers to a contract other than the registered one (`ScopeMismatch`)
* assets with a `Nonstandard` behavior profile (watch-only)
* ERC-20 calldata that is malformed, not exactly 68 bytes, has a dirty recipient word, has an amount above `u128`,
  or carries a non-zero `value` (`UnverifiableTransaction`)
* `eth_sign`, `personal_sign`, EIP-712, and arbitrary messages. These are never exposed, because only transaction bytes are signed.

## Strict parsing (A37)

The hand-written RLP codec enforces these bounds:

* input is limited to 128 KiB and list nesting to 8 levels
* single bytes and lengths must be in canonical form
* integers must have no leading zeros
* trailing bytes are rejected
* integer fields must fit their width: `u64` for nonce, gas, and chain id; `u128` for value and fees, even though RLP allows 32 bytes

Signatures must be low-s (EIP-2), with r and s in [1, n-1] and v ∈ {0, 1}. Signature bytes are 65 bytes: `r || s || v`.

## Evidence items

All hex is lowercase with no `0x` prefix.

| Key | Value |
|---|---|
| `chain_id` | 8-byte BE chain id; must equal the profile's (`identify_network`, build, verify) |
| `genesis_hash` | 32-byte hash of block 0; must equal the profile's `EvmNetworkBinding.genesis_hash` |
| `nonce:<sender>` | 8-byte BE account nonce (required by build and verify) |
| `base_fee`, `priority_fee` | 16-byte BE per-gas fees (build; templates without `EvmFeeFields`) |
| `gas_estimate` | canonical `evidence::GasEstimate` for the exact `(from, to, value, data)`; the gas limit must lie in `[gas, gas_limit_for_estimate(gas)]` (estimate + 20%) |
| `l1_fee_params` | canonical `evidence::L1FeeParams` from the OP Stack `GasPriceOracle`, including `getOperatorFee(gas)` for at least the gas limit; required when the binding's fee model is `OpStack` |
| `code:<sender>` | 32-byte keccak256 of the sender's code; anything but the empty-code hash (e.g. an EIP-7702 delegation) is refused |
| `code:<contract>` | 32-byte keccak256 of contract code at the evidence block. Required for ERC-20. The empty-code hash is rejected. |
| `code_bytes:<contract>` | the contract's runtime code; must hash to `code:<contract>`; an EIP-1167/ERC-7511 minimal proxy is refused |
| `storage:<contract>:<slot>` | 32-byte storage word; every slot in `evidence::PROXY_SLOTS` (EIP-1967 implementation, beacon, admin; EIP-1822 `PROXIABLE`) is required for ERC-20 and must be zero (a proxy is refused) |
| `allowances:<sender>` | canonical `evidence::AllowanceInventory` of the sender's outstanding ERC-20 allowances (from `Reconciler::allowance_inventory`), as of the evidence block or later; any entry is refused (§9.3) |
| `l2_safety_heads` | canonical `evidence::L2SafetyHeads` (safe and finalized L2 heights); read by `l2_settlement` under `OpStack` |
| `tx:<hash>` | canonical bytes of `evidence::TxObservation` (`observe`, `prove_invalidation`) |
| `signed_tx:<candidate_id>:<rev>` | signed bytes of each possibly-issued candidate (`prove_invalidation`) |

## Lifecycle

* `observe`: a missing `tx:` item returns `StaleEvidence`. `included = false` maps to `Submitted`.
  An included transaction maps to `Included` until `confirmations ≥ finality_depth`, then to `Finalized`.
  `fee_paid` includes the receipt's OP Stack operator fee.
* `l2_settlement`: on OP Stack chains, reports separately whether the inclusion is only on L2 (unsafe), safe on L1, or finalized on L1 (§9.4).
* `prove_invalidation` returns `Definitive` only when all of the following hold:
  * the evidence is at the profile's finality commitment
  * every candidate's signed bytes are present and recover to a single sender
  * the account nonce is greater than every candidate nonce
  * every family transaction is `included = false` with `nonce_consumed_by` naming a non-family transaction
  * that non-family transaction is included with at least `finality_depth` confirmations

  In every other case it returns `Unknown`.

## Spot verification (O03)

`src/spot` verifies the EVM calls a release-0 spot trade needs. By default it decodes K02's `OrderAccount`: `executeSwap` over four venue kinds (Uniswap and PancakeSwap V3 SwapRouter, SwapRouter02 and SmartRouter, the Universal Routers, Aerodrome), `executeBurn` for the CCTP v2 burn and `executeDeposit` for the Base fallback portal deposit, each with an EIP-712 mandate named by the owner-signed `ExecutorOrder` (D97, K02 `4a5332209`). `spot::routers` decodes every router call shape (D47). The earlier `execute` batch stays behind `K02Abi::LegacyExecuteBatch`, off by default. It also covers paired delivery and the Base fallback lanes. It sits beside the `ChainAdapter` path, which stays transfer-only. A spot candidate passes only through `spot::verify_spot_action`, under a profile that the sidecar enrols and the reservation pins. See [docs/o03-evm-spot-verification.md](../../docs/o03-evm-spot-verification.md).

## Tests

`cargo test -p oic-adapter-evm` runs the following:

* RLP classic vectors
* published EIP-1559 encodings and the EIP-155 example (digest and signed bytes)
* a proptest differential against `alloy-consensus` (dev-dependency only): signing hash, legacy hash, signer recovery, and tx hash
* acceptance cases A02, A04, A19, A20, and A37
* template fillable-field enforcement
* observation and invalidation
* fuzz-style proptests that feed arbitrary bytes to every decoder
