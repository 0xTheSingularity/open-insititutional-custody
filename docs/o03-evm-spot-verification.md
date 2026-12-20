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
| O03.05 allowances (#2451) | `spot/order_account.rs` (K02 `OrderAccount.executeSwap`, default); `spot/action.rs` (legacy batch) | `tests/spot_order_account.rs`, `contracts/test/OrderAccountCalldata.t.sol`, `scripts/o03-k02-order-account-check.sh`; legacy: `tests/spot_allowance.rs`, `contracts/test/SpotExecutor.t.sol` |
| O03.06 Ethereum and Base swaps (#2452) | `spot/order_account.rs` + `spot/swap.rs` (Uniswap v3 SwapRouter02) | `tests/spot_order_account.rs`, `tests/spot_swaps.rs` |
| D47 every swap router (#2452, #2453) | `spot/routers.rs`: Uniswap SwapRouter, SwapRouter02, Universal Router, PancakeSwap V3 and v2 routers, Aerodrome | `tests/spot_routers.rs` (`cast` vectors in `tests/vectors/o03_router_calls.json`) |
| O03.07 BNB swaps (#2453) | `spot/order_account.rs` (PancakeSwap V3, default); `spot/swap.rs` (PancakeSwap v2, legacy) | `tests/spot_order_account.rs`, `tests/spot_swaps.rs::bnb_refusal_matrix` |
| O03.08 CCTP burns (#2454) | `spot/cctp.rs` | `tests/spot_cctp.rs` (recorded Base burn 0xb759fff7…2b71) |
| O03.09 paired delivery (#2455) | `spot/delivery.rs` | `tests/spot_delivery.rs` |
| O03.10 Base fallback (#2456) | `spot/fallback.rs` | `tests/spot_fallback.rs` |

Run them with:

```sh
cargo test --locked -p oic-adapter-evm
cargo test --locked -p oic-cosign --test o03_spot_binding
forge test --root contracts
scripts/o03-k02-order-account-check.sh   # K02's real OrderAccount, fetched from uvm
```

## The K02 call the adapter expects

`SpotPolicy::k02_abi` selects the funded-contract ABI. The default, `K02Abi::OrderAccountExecuteSwap`, is K02's `OrderAccount` (uvm `contracts/evm/src/OrderAccount.sol` at `193e43fb2` on `r0/pkg-evm-order-account`, provisional). The outer transaction goes from the executor EOA to the account as `executeSwap(Mandate m, bytes signature, uint256 fee, bytes venueCall)` (selector `0xce44788b`). The mandate is a static tuple of 21 fields, encoded inline. The account approves the spender, makes the venue call and clears the allowance itself, so the calldata carries no approve or clear.

`verify_spot_action` refuses the candidate unless all of these hold:

* The mandate's network, account, grant id and deadline equal the chain, the profile's funded contract and the reservation.
* The EIP-712 digest (domain `UVM OrderAccount`, `0-provisional`, chain id, account) recovers the profile's enrolled desk owner from a 65-byte, low-s signature with `v` of 27 or 28.
* The entitlement equals the reservation id, and the branch and order nonce equal the reservation's.
* The route (router, spender, pool, tokens, fee tier, mapping digest) uses the profile's router as both router and spender. It hashes to one of the account's constructor venues, which the profile records. Its pool is the CREATE2 pool of its tokens and has code.
* The recipient is the account or its enrolled destination (`DESTINATION_MAY_RECEIVE`).
* `maxIn` equals the reserved input, and `minOut`, `netMinOut` and `maxOutsideCost` equal the reserved floors.
* The venue call passes the account's own `_checkVenueCall`: exact length and selector, matching fields, `amountOutMinimum` equal to `max(minOut, netMinOut + maxOutsideCost)`, a zero price limit, and an input that is non-zero and at most `maxIn`. The adapter also requires the input to equal the reservation exactly.
* The outer fee equals the reserved fee, is at most `maxFee`, and goes to the signed fee recipient.
* The account has no outstanding allowance.

Three checks show the encoding matches K02. First, `tests/spot_order_account.rs` reproduces K02's `cast`-generated vector `order_account_mandate_v0.json` (typehash, domain separator, struct hash, digest and recovered owner) and shows that each of the 21 fields is in the digest. Second, `contracts/test/OrderAccountCalldata.t.sol` re-encodes the adapter's calldata with solc and gets the same bytes, recovers the owner with `ecrecover`, and repeats the venue-call check. Third, `scripts/o03-k02-order-account-check.sh` runs that calldata through K02's real contract in Foundry: the swap executes, the fee is paid, the allowance ends at zero, the entitlement is consumed and a replay reverts. These are simulator results only. No chain and no CuEVM run was involved.

`OrderAccount` calls only `exactInputSingle`, so PancakeSwap v2 and the CCTP burn need `K02Abi::LegacyExecuteBatch`. Under the default switch they are refused with `UnsupportedCapability`. That legacy shape is `execute(bytes32 reservationId, uint256 deadline, (address target, uint256 value, bytes data)[] calls)` (selector `0x52f7ee26`): exactly `token.approve(spender, amount)`, one call to `spender`, then `token.approve(spender, 0)`. `contracts/test/SpotExecutor.t.sol` is a fixture of that shape, not a K02 contract.

The verifier refuses any deadline at or before the evidence observation time. That is stricter than the account's inclusive deadline.

## What the adapter cannot check in K02's ABI

The adapter has no storage evidence for the following, so the account alone enforces them:

* whether the grant is active and whether the transaction sender is the grant's current executor (`grantActive`, `executor`)
* whether the entitlement or order nonce was already consumed (`consumedBy`, `orderNonceUsed`)
* whether the venue set on chain is the one the profile records (`approvedVenue` is a mapping without enumeration)
* whether the account holds `amountIn + fee` of the input token
* what the router actually returns: the measured input, fee and output checks run on chain

The account also accepts outer calldata with bytes appended after the canonical encoding, because Solidity's decoder ignores them. The adapter refuses them. The verifier does not see the gas the executor pays, and `OrderAccount` does not reimburse it.

## Pinned fixtures

The token, router, factory, messenger and portal addresses are the mainnet deployments. Pool derivation reproduces the deployed pools. PancakeSwap V3 USDT/WBNB 0.05% derives to `0x36696169C63e42cd08ce11f5deeBbCeBae652050` from the PoolDeployer `0x41ff9AA7…071c9` and init code hash `6ce8eb47…0f7e2`. Its router is SmartRouter `0x13f4EA83…68Dd4`. The mandate fixtures sign with K02's public test desk key `keccak256("k02-desk")`, owner `0x80E40d1D6B5454B1246276cADC6679B797Fc2D97`. Ethereum USDC/WETH 0.05% derives to `0x88e6A0c2dDD26FEEb64F039a2c41296FcB3f5640` and Base USDC/WETH 0.05% to `0xd0b53D9277642d899DF5C87A3966A349A798F224`, both from init code hash `e34f199b…b8b54`. PancakeSwap WBNB/USDT derives to `0x16b9a82891338f9bA80E2D6970FddA79D1eb0daE` from `00fb7f63…69bd5`. The BNB output contract is `0x55d398326f99059ff775485246999027b3197955` (BSC-USD, 18 decimals). Executor keys, funded contracts, evidence and amounts are synthetic.

| Fixture | SHA-256 |
| --- | --- |
| OrderAccount profile, Ethereum | `4c7030bca74a0111eec0973ec73069f85cadd19f54974a6684f599a31326d48a` |
| OrderAccount profile, Base | `bab98a078c021b98f9eab6600c4c99fcdc5e180ba059cb292e16d89e2641dc20` |
| OrderAccount profile, BNB (PancakeSwap V3) | `039fa1b359c317f8a88673103fea595a75e0594967adb6cdbec2662560e1a6be` |
| OrderAccount candidate commitment, Ethereum | `77dab6dc90fe8f7caea575f5429098014f3363bf18869d5bc02224f286d3daec` |
| OrderAccount candidate commitment, Base | `1e304e4b0a010ab4dc6cfeb1bfa0bb9aabd7587956dd961b22a2b38cbf3fba96` |
| OrderAccount candidate commitment, BNB | `dfbe7d2b32fc682a170188256d41d460d18bbbb9c059d099db04176e6e69f982` |
| Mandate digest, Ethereum | `4c0eadb3eaae05e249e56aeba8e25bce8dc5fc87330b54b97bfca8a858210957` |
| legacy profile `ethereum-uniswapv3exactinputsingle-v1` | `0fdd8158e1ed0a50a2a99fea1dc87919815eee506940537eb9ed75b36718ecd8` |
| legacy profile `base-uniswapv3exactinputsingle-v1` | `c03c37863845d092f8deae4b5e95cf00e74b0c4d0fe785035155b35381f4e8d6` |
| legacy profile `bnb-pancakev2exacttokensfortokens-v1` | `2b6695eb0f9fe1103925e6ab2a9919af9e48797f299ba77167eb01fef28a4c39` |
| legacy profile `base-cctpv2depositforburn-v1` | `bfcad86d48318333b7c27fffa6f5262e482429d479aa5f93c79e6752d601ddac` |
| legacy profile `ethereum-opportaldeposit-v1` | `6560c737bc3b325d38b5679fb4f43c5e73fb644e617bff344673217e3a76bdb9` |
| UTH manifest (generation 4) | `8599d0a74bd57ef5686840c7786524bfae8e0d53fada2e6090bbc39c692041b9` |
| legacy Ethereum swap candidate commitment | `e6de9f6c3b7310e06b0e8b44167b5f54a26c998b8f6028cc5cf7c70b293811ce` |
| legacy Base swap candidate commitment | `6e6794aea9cb1223ec1c1f66df3273e2f398f407668d94ec5a8e6d70269eeb32` |
| legacy BNB swap candidate commitment | `d030f69510ecc891dc898f8d53ba585f3225ff1775b9ec3018c9069ece00f1e2` |

## Naman's rulings

| Decision | Ruling | What the code does |
| --- | --- | --- |
| D14 | Pin the CCTP relay | `allow_zero_cctp_caller` defaults to `false`. The flag stays only because its tests cover the refusal. |
| D15 | USDT on BNB | The BNB fixtures and the OrderAccount BNB route use USDT (`0x55d3…7955`, 18 decimals). |
| D16 | Names from Naman | No code. |
| D47 | Decode every swap router | `spot/routers.rs` decodes Uniswap SwapRouter (`exactInputSingle`, `exactInput`), SwapRouter02 (`exactInputSingle`, `exactInput`, v2 `swapExactTokensForTokens`), the Universal Router (`V3_SWAP_EXACT_IN`, `V2_SWAP_EXACT_IN`), PancakeSwap's V3 and v2 equivalents, and Aerodrome on Base. `SpotProfile::router_family` names the family. Only single-hop swaps from the order's input to its output verify. The Universal Router pulls input through Permit2, which neither K02 call grants, so it verifies but is not signed. |
| D63 | Exact min out | `allow_stricter_min_out` defaults to `false`, matching `EXACT_MIN_OUT`. |
| D73 | Refuse a starting allowance | `allow_starting_allowance` defaults to `false`; under `OrderAccount` it is always refused. |
| D74 | One exact credit per asset | `allow_split_delivery_credits` defaults to `false`. |
| D75 | K02 adds typed CCTP burn and portal calls; PancakeSwap v2 drops | `K02Abi::OrderAccountExecuteSwap` is the default. The CCTP and portal decoders still read the legacy batch until K02 publishes its typed calls on `r0/pkg-evm-order-account`; K02's head is still `193e43fb2`. `LegacyExecuteBatch` stays off by default, because removing it would delete the PancakeSwap v2, CCTP and fallback tests. |
| D76 | Aliased contract sender | `fallback::effective_base_caller` always applies the OP Stack alias to the L1 funded contract. There is no switch. |
| D85 | Entitlement = OIC reservation id | `verify_order_account` requires `mandate.entitlement == order.reservation_id`. |
| D86 | Mapping digest pinned per venue | The profile's `OrderAccountVenue::mapping_digest` must hash into the mandate's venue id. |

`SpotPolicy::default()` is the ruled setting.

## Not done here

* The uvm sidecar side of O03.02 (`wallet/eto-signer/src/protocol.rs`, `engine.rs`, `tests/sidecar.rs`) is off limits to this package; `mpc-reservations` owns `wallet/`. The cosign binding it needs is in place.
* W01 must re-check the recovered sender on the assembled transaction and record profile digests (O03.03 and O03.01).
* K02 owns the funded contract. The adapter matches `OrderAccount` at `193e43fb2`, and a new K02 revision needs this vector and script rerun.
* `OrderAccount` at `193e43fb2` has no CCTP burn (O03.08) or OP portal deposit (O03.10) call. D75 has K02 add them; the adapter decodes them once K02 pushes. PancakeSwap v2 drops from release 0.
* K02's `DeliveryClaim` (K02.08) is an on-chain claim: an 11-field `Claim`, an id of `keccak256(abi.encode(TAG, chainid, contract, claim))`, provider-only staging and separate token and native beneficiaries. `spot/delivery.rs` (O03.09) is an off-chain state machine over credit evidence. It does not yet decode `DeliveryClaim` calls or events.
* D76 ruled for the aliased contract sender. K02's Base-lane tests still refuse an aliased contract sender, so K02 must change them.
* Staffing, independent review and the BNB issuer, backing, mint-control and desk decisions (O03.07) need Naman.
