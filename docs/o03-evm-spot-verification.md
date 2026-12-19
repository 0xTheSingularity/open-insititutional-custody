# O03: verifying the EVM calls a spot trade needs

**Status: isolated preparation on `r0/pkg-oic-o03`, checked on CPU against recorded calldata and simulators.** Nothing here has signed for a live chain, and nothing is reviewed. Closing O03 ([0xTheSingularity/uvm#2146](https://github.com/0xTheSingularity/uvm/issues/2146)) still needs O02 ([#2135](https://github.com/0xTheSingularity/uvm/issues/2135)), K02 ([#2138](https://github.com/0xTheSingularity/uvm/issues/2138)), an independent reviewer, and the W01 integration.

The spot verifier lives in `crates/adapter-evm/src/spot` and is separate from `EvmAdapter`. The `ChainAdapter` transfer path still refuses every contract call. A spot candidate passes only through `spot::verify_spot_action`, under a profile that the sidecar enrols and the reservation pins. Every refusal happens before any nonce claim.

## What each ticket got

| Ticket | Code | Tests |
| --- | --- | --- |
| O03.01 profiles (#2447) | `spot/profile.rs`: versioned `SpotProfile`, `select_profile`, `SpotPolicy` | `tests/adapter.rs::spot_profiles_leave_transfer_behavior_unchanged`, `tests/spot_profile_envelope.rs` |
| O03.02 binding (#2448) | `crates/cosign/src/spot.rs`: `SpotBinding`, `SpotCosignValidator` | `crates/cosign/tests/o03_spot_binding.rs` |
| O03.03 envelope (#2449) | `spot/envelope.rs` | `tests/spot_profile_envelope.rs` (alloy-encoded signing hashes, alloy signer recovery) |
| O03.04 assets (#2450) | `spot/assets.rs` | `tests/spot_assets.rs` |
| O03.05 allowances (#2451) | `spot/action.rs` | `tests/spot_allowance.rs`, `contracts/test/SpotExecutor.t.sol` |
| O03.06 Ethereum and Base swaps (#2452) | `spot/swap.rs` (Uniswap v3 SwapRouter02) | `tests/spot_swaps.rs` |
| O03.07 BNB swaps (#2453) | `spot/swap.rs` (PancakeSwap v2) | `tests/spot_swaps.rs::bnb_refusal_matrix` |
| O03.08 CCTP burns (#2454) | `spot/cctp.rs` | `tests/spot_cctp.rs` (recorded Base burn 0xb759fff7…2b71) |
| O03.09 paired delivery (#2455) | `spot/delivery.rs` | `tests/spot_delivery.rs` |
| O03.10 Base fallback (#2456) | `spot/fallback.rs` | `tests/spot_fallback.rs` |

Run them with:

```sh
cargo test --locked -p oic-adapter-evm
cargo test --locked -p oic-cosign --test o03_spot_binding
forge test --root contracts
```

## The K02 action shape the adapter expects

The outer transaction goes from the executor EOA to the funded contract as `execute(bytes32 reservationId, uint256 deadline, (address target, uint256 value, bytes data)[] calls)` (selector `0x52f7ee26`). A swap or burn is exactly three calls: `token.approve(spender, amount)`, one call to `spender`, then `token.approve(spender, 0)`. The contract reverts after `deadline`, refuses a reused reservation, and requires every allowance it granted in the batch to be zero at the end. `contracts/test/SpotExecutor.t.sol` holds a fixture of that shape, not the reviewed K02 contract. Its tests show a zero final allowance on success, forced revert and expiry, read from the token's storage slot. They also show balance deltas only on success, and a revert when a missing clearance would leave a residual.

The executor contract's deadline is the native execution deadline for SwapRouter02, whose `exactInputSingle` struct has no deadline. PancakeSwap v2 carries its own deadline argument, which must equal the signed one. The verifier refuses any deadline at or before the evidence observation time.

## Pinned fixtures

The token, router, factory, messenger and portal addresses are the mainnet deployments. Pool derivation reproduces the deployed pools. Ethereum USDC/WETH 0.05% derives to `0x88e6A0c2dDD26FEEb64F039a2c41296FcB3f5640` and Base USDC/WETH 0.05% to `0xd0b53D9277642d899DF5C87A3966A349A798F224`, both from init code hash `e34f199b…b8b54`. PancakeSwap WBNB/USDT derives to `0x16b9a82891338f9bA80E2D6970FddA79D1eb0daE` from `00fb7f63…69bd5`. The BNB output contract is `0x55d398326f99059ff775485246999027b3197955` (BSC-USD, 18 decimals). Executor keys, funded contracts, evidence and amounts are synthetic.

| Fixture | SHA-256 |
| --- | --- |
| profile `ethereum-uniswapv3exactinputsingle-v1` | `893152d941a56d81e7237f776d0c4ef046156449c4220b9bb406f12d84638cc9` |
| profile `base-uniswapv3exactinputsingle-v1` | `3f9f1fb26466e56cb8257b0b992ed0a93544c756452848e527ad6d91790e296e` |
| profile `bnb-pancakev2exacttokensfortokens-v1` | `ca27461e8e3ffac0ddc4d03d2927e9fae9906592d46e52f894795a0ebccfe9f7` |
| profile `base-cctpv2depositforburn-v1` | `3b6202ca3f8273583dfc50a23387387e208d2b283ee171306b4ed44bca66bdf3` |
| profile `ethereum-opportaldeposit-v1` | `61e5e3910f09d92591a7fd77c25f9fa762b6f7aec4e0c8849d08d11e2a89a5ed` |
| UTH manifest (generation 4) | `8599d0a74bd57ef5686840c7786524bfae8e0d53fada2e6090bbc39c692041b9` |
| Ethereum swap candidate commitment | `e6de9f6c3b7310e06b0e8b44167b5f54a26c998b8f6028cc5cf7c70b293811ce` |
| Base swap candidate commitment | `6e6794aea9cb1223ec1c1f66df3273e2f398f407668d94ec5a8e6d70269eeb32` |
| BNB swap candidate commitment | `d030f69510ecc891dc898f8d53ba585f3225ff1775b9ec3018c9069ece00f1e2` |

## Choices coded as defaults

Each choice is a field of `spot::profile::SpotPolicy`. `SpotPolicy::default()` is the recommended setting, and tests cover both settings.

| Switch | Default | Why |
| --- | --- | --- |
| `allow_zero_cctp_caller` | `false` (pin the relay; board D14) | A zero caller lets a third party mint first. |
| `allow_stricter_min_out` | `false` (the floor must equal the signed one) | Byte-equal limits are easier to audit; a higher floor only adds revert risk. |
| `allow_starting_allowance` | `false` (refuse) | O03.05: refuse until the account policy defines safe handling. |
| `allow_split_delivery_credits` | `false` (one exact credit per asset) | One credit per asset makes "one wei short" and duplicates unambiguous. |

## Not done here

* The uvm sidecar side of O03.02 (`wallet/eto-signer/src/protocol.rs`, `engine.rs`, `tests/sidecar.rs`) is off limits to this package; `mpc-reservations` owns `wallet/`. The cosign binding it needs is in place.
* W01 must re-check the recovered sender on the assembled transaction and record profile digests (O03.03 and O03.01).
* K02 owns the reviewed funded contract. The fixture above shows the shape the adapter decodes and nothing more.
* Staffing, independent review and the BNB issuer, backing, mint-control and desk decisions (O03.07) need Naman.
