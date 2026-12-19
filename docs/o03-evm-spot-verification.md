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
| OrderAccount profile, Ethereum | `b403399a6fd3f412bcf3cb1c7654f16118bc486bf2d6f8056ed7cdb67871b4fc` |
| OrderAccount profile, Base | `487af1c0f8d785ee68d81b9168e5b07b02c64ec2f6d859976960372bfc719048` |
| OrderAccount profile, BNB (PancakeSwap V3) | `0f9724b60db3d7298cf9e2c6c7602ca7457a200c7e89efc1f843a50eee6f2ea7` |
| OrderAccount candidate commitment, Ethereum | `77dab6dc90fe8f7caea575f5429098014f3363bf18869d5bc02224f286d3daec` |
| OrderAccount candidate commitment, Base | `1e304e4b0a010ab4dc6cfeb1bfa0bb9aabd7587956dd961b22a2b38cbf3fba96` |
| OrderAccount candidate commitment, BNB | `dfbe7d2b32fc682a170188256d41d460d18bbbb9c059d099db04176e6e69f982` |
| Mandate digest, Ethereum | `4c0eadb3eaae05e249e56aeba8e25bce8dc5fc87330b54b97bfca8a858210957` |
| legacy profile `ethereum-uniswapv3exactinputsingle-v1` | `d1d25789ada40aae617536dc5058b33ed1e4974d79b1c078bbda4e0c31164fc0` |
| legacy profile `base-uniswapv3exactinputsingle-v1` | `e539f2d75ffb0d5a65f648c6727fc0691d1484b4d49887786f34989a20da6baf` |
| legacy profile `bnb-pancakev2exacttokensfortokens-v1` | `de9edc516cadebf16d7af0b212dc7d5311562befa1492b3899249fddc12cefb8` |
| legacy profile `base-cctpv2depositforburn-v1` | `805f94191d3359754bc98ee2042057243e4d1129df9b050c31d2bcceed614f76` |
| legacy profile `ethereum-opportaldeposit-v1` | `cb7f716811b05836f3503c93fa74a127119f8089c0022b975f5ab607a7824df9` |
| UTH manifest (generation 4) | `8599d0a74bd57ef5686840c7786524bfae8e0d53fada2e6090bbc39c692041b9` |
| legacy Ethereum swap candidate commitment | `e6de9f6c3b7310e06b0e8b44167b5f54a26c998b8f6028cc5cf7c70b293811ce` |
| legacy Base swap candidate commitment | `6e6794aea9cb1223ec1c1f66df3273e2f398f407668d94ec5a8e6d70269eeb32` |
| legacy BNB swap candidate commitment | `d030f69510ecc891dc898f8d53ba585f3225ff1775b9ec3018c9069ece00f1e2` |

## Choices coded as defaults

Each choice is a field of `spot::profile::SpotPolicy`. `SpotPolicy::default()` is the recommended setting, and tests cover both settings.

| Switch | Default | Why |
| --- | --- | --- |
| `allow_zero_cctp_caller` | `false` (pin the relay; board D14) | A zero caller lets a third party mint first. |
| `allow_stricter_min_out` | `false` (the floor must equal the signed one) | Byte-equal limits are easier to audit; a higher floor only adds revert risk. |
| `allow_starting_allowance` | `false` (refuse) | O03.05: refuse until the account policy defines safe handling. Legacy batch only: `OrderAccount` reverts on any starting allowance, so the adapter always refuses one there. |
| `allow_split_delivery_credits` | `false` (one exact credit per asset) | One credit per asset makes "one wei short" and duplicates unambiguous. |
| `k02_abi` (D75) | `OrderAccountExecuteSwap` | It is K02's contract. `LegacyExecuteBatch` keeps the PancakeSwap v2 and CCTP paths until K02 has a call for them. |

`allow_stricter_min_out` also stands in for K02's `EXACT_MIN_OUT = false`. The adapter mirrors `DESTINATION_MAY_RECEIVE = true` as `order_account::DESTINATION_MAY_RECEIVE`.

Under `OrderAccount` the adapter also assumes the following until F01 decides:

* The mandate's `entitlement` is the OIC reservation id. K02 calls entitlement ids synthetic until F01.07.
* The mapping digest comes from the reservation and is pinned per venue in the profile. It is not derived from the UTH manifest digest, because K02 hashes it per route.

## Not done here

* The uvm sidecar side of O03.02 (`wallet/eto-signer/src/protocol.rs`, `engine.rs`, `tests/sidecar.rs`) is off limits to this package; `mpc-reservations` owns `wallet/`. The cosign binding it needs is in place.
* W01 must re-check the recovered sender on the assembled transaction and record profile digests (O03.03 and O03.01).
* K02 owns the funded contract. The adapter matches `OrderAccount` at `193e43fb2`, and a new K02 revision needs this vector and script rerun.
* `OrderAccount` has no PancakeSwap v2 path, no CCTP burn (O03.08) and no OP portal deposit (O03.10). Those stay on the legacy batch until K02 adds calls for them.
* K02's `DeliveryClaim` (K02.08) is an on-chain claim: an 11-field `Claim`, an id of `keccak256(abi.encode(TAG, chainid, contract, claim))`, provider-only staging and separate token and native beneficiaries. `spot/delivery.rs` (O03.09) is an off-chain state machine over credit evidence. It does not yet decode `DeliveryClaim` calls or events.
* The Base fallback default (D76) has the L1 funded contract call the portal and arrive aliased. K02's Base-lane tests keep an L1 EOA's address and refuse an aliased contract sender. `spot/fallback.rs` follows D76 until Naman decides.
* Staffing, independent review and the BNB issuer, backing, mint-control and desk decisions (O03.07) need Naman.
