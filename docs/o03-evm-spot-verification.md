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
| O03.05 allowances (#2451) | `spot/order_account.rs` (K02 `OrderAccount`, default); `spot/action.rs` (legacy batch) | `tests/spot_order_account.rs`, `contracts/test/OrderAccountCalldata.t.sol`, `scripts/o03-k02-order-account-check.sh`; legacy: `tests/spot_allowance.rs`, `contracts/test/SpotExecutor.t.sol` |
| O03.06 Ethereum and Base swaps (#2452) | `spot/order_account.rs` + `spot/swap.rs` (Uniswap v3 SwapRouter02) | `tests/spot_order_account.rs`, `tests/spot_swaps.rs` |
| D47 every swap router (#2452, #2453) | `spot/routers.rs`: Uniswap SwapRouter, SwapRouter02, Universal Router, PancakeSwap V3 and v2 routers, Aerodrome | `tests/spot_routers.rs` (`cast` vectors in `tests/vectors/o03_router_calls.json`) |
| O03.07 BNB swaps (#2453) | `spot/order_account.rs` (PancakeSwap V3, default); `spot/swap.rs` (PancakeSwap v2, legacy) | `tests/spot_order_account.rs`, `tests/spot_swaps.rs::bnb_refusal_matrix` |
| O03.08 CCTP burns (#2454) | `spot/order_account.rs` (K02 `executeBurn`) and `spot/cctp.rs` | `tests/spot_cctp.rs` (recorded Base burn 0xb759fff7…2b71) |
| O03.09 paired delivery (#2455) | `spot/delivery.rs` | `tests/spot_delivery.rs` |
| O03.10 Base fallback (#2456) | `spot/fallback.rs` (`verify_k02_deposit` for K02 `executeDeposit`) | `tests/spot_fallback.rs` |

Run them with:

```sh
cargo test --locked -p oic-adapter-evm
cargo test --locked -p oic-cosign --test o03_spot_binding
forge test --root contracts
scripts/o03-k02-order-account-check.sh   # K02's real OrderAccount, fetched from uvm
```

## The K02 call the adapter expects

`SpotPolicy::k02_abi` selects the funded-contract ABI. The default, `K02Abi::OrderAccountExecuteSwap`, is K02's `OrderAccount` (uvm `contracts/evm/src/OrderAccount.sol` at `53ebf9776` on `r0/pkg-evm-order-account`, provisional). The executor calls one of three typed functions. Each takes the owner-signed EIP-712 `ExecutorOrder` first (D97), then the mandate as a static tuple, then the owner's signature over the order:

| Call | Selector | Mandate | What the account calls |
| --- | --- | --- | --- |
| `executeSwap(ExecutorOrder, Mandate, bytes signature, uint256 fee, bytes call)` | `0x389404b2` | 22 fields, including `venueKind` | the executor's venue call, which must equal `venueCall(m, amountIn)` byte for byte |
| `executeBurn(ExecutorOrder, BurnMandate, bytes signature)` | `0x438420c0` | 15 fields | `depositForBurn` (`0x8e0250ee`), built from the mandate |
| `executeDeposit(ExecutorOrder, DepositMandate, bytes signature, bytes data)` | `0x2cf00e62` | 12 fields | `depositTransaction` (`0xe9e05c42`), built from the mandate, with `keccak256(data) == dataHash` |

The `ExecutorOrder` is the type OIC's cosign crate signs (`release0::ExecutorOrder`, D81): domain `EIP712Domain(string name,string version)` with `UVM Executor Order` and `0-provisional`, no chain id. Its `mandate` field is the EIP-712 digest of the executed mandate, and `uihRoot` is the order id. The account checks the owner's signature over the order and that `order.mandate` equals the mandate's digest (`MandateMismatch`); it reads none of the order's other fields. The mandate itself is no longer signed.

Swaps use four venue kinds (D47):

| `venueKind` | Routers | Call | Input |
| --- | --- | --- | --- |
| 0 | Uniswap V3 SwapRouter, PancakeSwap V3 SwapRouter | `exactInputSingle` with deadline (`0x414bf389`) | exact approve, cleared after |
| 1 | Uniswap SwapRouter02, PancakeSwap SmartRouter | `exactInputSingle` (`0x04e45aaf`) | exact approve, cleared after |
| 2 | Uniswap and PancakeSwap Universal Routers | `execute(bytes,bytes[],uint256)` with one `V3_SWAP_EXACT_IN` and `payerIsUser = false` | exact transfer to the router; no Permit2 allowance |
| 3 | Aerodrome (Base) | `swapExactTokensForTokens` over one route; `fee` is the stable flag (above 1 is no route, `BadVenue`), `pool` the factory | exact approve, cleared after |

`verify_spot_action` refuses a swap or burn unless all of these hold:

* The mandate's network, account, grant id, deadline, entitlement (the reservation id, D85), branch and order nonce equal the chain, the profile's funded contract and the reservation.
* The order's digest recovers the profile's enrolled owner from a 65-byte, low-s signature with `v` of 27 or 28, and the order's `mandate` equals the mandate's EIP-712 digest (domain `UVM OrderAccount`, `0-provisional`, chain id, account). A signature over the mandate digest alone, the pre-D97 form, is refused.
* The order has at least one action, and every action's `payloadDigest` is the executed mandate's digest (D100), not the outer transaction's payload digest. K02 `53ebf9776` reverts `NoActions` and `PayloadMismatch(i)` for the same cases.
* The order's digest equals the signed order digest the reservation authorizes (`OrderAccountTerms::order_digest`, `DepositRefs::order_digest`). The account cannot check this, because it does not know the reservation.
* A swap's route uses the profile's router family as its venue kind and the profile's router as router and spender. It hashes, with its mapping digest (D86), to one of the account's constructor venues, and its pool is the derived pool with code: CREATE2 for kinds 0 to 2, the Aerodrome clone for kind 3.
* The recipient is the account or its enrolled destination. `maxIn` equals the reserved input, and `minOut`, `netMinOut` and `maxOutsideCost` equal the reserved floors.
* The venue call equals `venueCall(m, floor, amountIn)` for the reserved input, with `amountOutMinimum = max(minOut, netMinOut + maxOutsideCost)` exactly (D63). A Universal Router call with `payerIsUser = true` is refused by name.
* The outer fee equals the reserved fee, is at most `maxFee`, and goes to the signed fee recipient.
* A burn's route (messenger, token, domain, mint recipient, destination caller) is a constructor burn route. The `depositForBurn` the account builds passes the existing CCTP checks: the authenticated Solana token account, a zero destination caller by default, so anyone may mint to the fixed recipient (D113 (c)), or the relay an order pins, the fee ceiling and the finality threshold.
* The account has no outstanding allowance.

`fallback::verify_k02_deposit` checks the L1 `executeDeposit` against the fallback plan in the same way: the deposit lane's reservation, an enrolled portal route to the Base account, zero value, the planned gas limit, data equal to the authorized payload and hashing to `dataHash`, and a payload that is the direct lane's K02 call on the Base account. It also requires the Base account's `l1Counterpart` to be the L1 funded account, so the aliased caller is admitted there (D76). That value is `OrderAccountPortalRoute::l1_counterpart` on the L1 profile's portal route, so the reservation's profile digest pins it and a requester cannot supply another. A route without it refuses every deposit. O01's `executor.rs` has no reservation to pin the profile, so it refuses `executeDeposit`.

Five checks show the encoding matches K02. First, `tests/spot_order_account.rs` reproduces K02's `cast`-generated vector `order_account_mandate_v0.json`: typehash, domain separator, struct hash and digest for all three mandates, and byte for byte every call the vector holds (venue kinds 0 to 3, `depositForBurn` and `depositTransaction`). The vector's signatures are over the mandate digests and predate D97, so they now check only the recovery code. Second, the same file reproduces K02's `oic_executor_order_v0.json`, a copy of OIC's eth-account O01 order vector: domain, struct hash, digest `0x2de48b13…d470` and owner. It refuses the high-s twin, a bare `v` and a change to any order or action field. Third, the burn, portal and venue route ids match `cast` values. Fourth, `contracts/test/OrderAccountCalldata.t.sol` re-encodes the adapter's `executeSwap` calldata with solc, gets the same bytes, requires the order to name the mandate digest and recovers the owner over the order with `ecrecover`. Fifth, `scripts/o03-k02-order-account-check.sh` runs the adapter's `executeSwap`, `executeBurn` and `executeDeposit` calldata through K02's real contract in Foundry. The account recomputes each order digest and accepts the owner's signature. The swap executes and pays the fee, the burn calls the messenger with the exact allowance, and the deposit reaches the portal with the exact target, gas limit and data. Each allowance ends at zero and each entitlement is consumed. A replay, a trailing byte and dirty padding revert, and so does an order changed after signing. The script also runs OIC's order vector through `orderDigest` and `checkOrder`. These are simulator results only. No chain and no CuEVM run was involved.

`K02Abi::LegacyExecuteBatch` is a rejected path (D75), kept off by default so its PancakeSwap v2, CCTP and fallback tests keep running. That shape is `execute(bytes32 reservationId, uint256 deadline, (address target, uint256 value, bytes data)[] calls)` (selector `0x52f7ee26`): exactly `token.approve(spender, amount)`, one call to `spender`, then `token.approve(spender, 0)`. `contracts/test/SpotExecutor.t.sol` is a fixture of that shape, not a K02 contract. Under the default, a PancakeSwap v2 order is refused with `UnsupportedCapability`.

The verifier refuses any deadline at or before the evidence observation time. That is stricter than the account's inclusive deadline.

## What the adapter cannot check in K02's ABI

The adapter has no storage evidence for the following, so the account alone enforces them:

* whether the grant is active and whether the transaction sender is the grant's current executor or the L1 alias (`grantActive`, `executor`, `l1Alias`)
* whether the entitlement or order nonce was already consumed (`consumedBy`, `orderNonceUsed`)
* whether the venue and route sets on chain are the ones the profile records (`approvedVenue` and `approvedRoute` are mappings without enumeration)
* whether the account holds `amountIn + fee` of the input token, or the native `value` a deposit forwards
* what the router actually returns: the measured input, fee and output checks run on chain

Both the account and the adapter refuse outer calldata that is not the canonical encoding: a trailing byte, dirty padding or a non-standard offset. The account reverts `NonCanonicalCalldata()` on all three entry points, and the script asserts it for a trailing byte and dirty padding. The verifier does not see the gas the executor pays, and `OrderAccount` does not reimburse it.

## Pinned fixtures

The token, router, factory, messenger and portal addresses are the mainnet deployments. Pool derivation reproduces the deployed pools. PancakeSwap V3 USDT/WBNB 0.05% derives to `0x36696169C63e42cd08ce11f5deeBbCeBae652050` from the PoolDeployer `0x41ff9AA7…071c9` and init code hash `6ce8eb47…0f7e2`. Its router is SmartRouter `0x13f4EA83…68Dd4`. The fixture orders sign with K02's public test desk key `keccak256("k02-desk")`, owner `0x80E40d1D6B5454B1246276cADC6679B797Fc2D97`. Ethereum USDC/WETH 0.05% derives to `0x88e6A0c2dDD26FEEb64F039a2c41296FcB3f5640` and Base USDC/WETH 0.05% to `0xd0b53D9277642d899DF5C87A3966A349A798F224`, both from init code hash `e34f199b…b8b54`. PancakeSwap WBNB/USDT derives to `0x16b9a82891338f9bA80E2D6970FddA79D1eb0daE` from `00fb7f63…69bd5`. The BNB output contract is `0x55d398326f99059ff775485246999027b3197955` (BSC-USD, 18 decimals). Executor keys, funded contracts, evidence and amounts are synthetic.

Profile and manifest rows are SHA-256 digests; mandate and ExecutorOrder rows are EIP-712 digests. Candidate rows are the release-0 candidate digest (D96), `SHA256(u32be(19) || "OIC/R0/CANDIDATE/v1" || unsigned tx bytes)`, which `oic_cosign::release0::candidate_digest` and `oic_adapter_evm::spot::candidate_digest` both compute and the spot binding compares.

| Fixture | Digest |
| --- | --- |
| OrderAccount profile, Ethereum | `b64d812fadf4c28ed66698e5de361d2b93afa478752f7332d91809f82d993925` |
| OrderAccount profile, Base | `bd870494d4e2db7a15a88e593f377a5e11842f5ac515a925231e22334a6915fd` |
| OrderAccount profile, BNB (PancakeSwap V3) | `059e824f8810bd7e72beae0d4d0fd33b434a449817534e0ee3d67c7607594efa` |
| OrderAccount candidate digest, Ethereum | `21f217ef1ab87fbcdf4ecc76d34cea8596ef4b26ddb30e01b6df44196b8c9722` |
| OrderAccount candidate digest, Base | `b9780120cdd20032e9a60c7b32699e36fdbd3be572e80b3802a37630dbbf45a0` |
| OrderAccount candidate digest, BNB | `3eba933b86903b8052f968d60c4d0af9339f9fe255da60ff8d54444a82695d71` |
| OrderAccount burn profile, Base | `fbd9b1e8d4f772fd28674b0895ddeeb08ac6fd73abcc5d8caa46cff9c741b367` |
| OrderAccount burn candidate digest, Base | `fafeb2421e8962ea1b58b9485c3f4aea05a3bf264beeac28dafdd1ab038ec63a` |
| Mandate digest, Ethereum | `e3f890673666486e115b65cdc941cf89fd2fb7294a203ae470333b63de2418e2` |
| ExecutorOrder digest, Ethereum swap fixture | `68b1fdf02915ad09fc6c3e3fee16aa54d92f59b8b01c8a336cadb24cda634caa` |
| ExecutorOrder digest, OIC O01 vector (K02 copy) | `2de48b139b5310f3568b96a90ed229957ae380201a3f026f6ff58196faacd470` |
| legacy profile `ethereum-uniswapv3exactinputsingle-v1` | `0fdd8158e1ed0a50a2a99fea1dc87919815eee506940537eb9ed75b36718ecd8` |
| legacy profile `base-uniswapv3exactinputsingle-v1` | `c03c37863845d092f8deae4b5e95cf00e74b0c4d0fe785035155b35381f4e8d6` |
| legacy profile `bnb-pancakev2exacttokensfortokens-v1` | `2b6695eb0f9fe1103925e6ab2a9919af9e48797f299ba77167eb01fef28a4c39` |
| legacy profile `base-cctpv2depositforburn-v1` | `bfcad86d48318333b7c27fffa6f5262e482429d479aa5f93c79e6752d601ddac` |
| legacy profile `ethereum-opportaldeposit-v1` | `6560c737bc3b325d38b5679fb4f43c5e73fb644e617bff344673217e3a76bdb9` |
| UTH manifest (generation 4) | `8599d0a74bd57ef5686840c7786524bfae8e0d53fada2e6090bbc39c692041b9` |
| legacy Ethereum swap candidate digest | `0717cbbd1f4ac4bc20ca7f1db144b6a16d3fce2620889a859a45ad0a5fbf7490` |
| legacy Base swap candidate digest | `536846722895c2013ba324a2c4347d4b5d215ebb17c4b36c06a2ec604c44ea2a` |
| legacy BNB swap candidate digest | `565f2a3f01a3c87a5f61bf9879247742dbd40c3ec84b189ab45ea92f7bbcdaf0` |

## Naman's rulings

| Decision | Ruling | What the code does |
| --- | --- | --- |
| D14 | Pin the CCTP relay | Replaced by D113 (c). The old refusal of a zero caller survives only as `refuse_zero_cctp_caller` (default `false`), kept for its test. |
| D15 | USDT on BNB | The BNB fixtures and the OrderAccount BNB route use USDT (`0x55d3…7955`, 18 decimals). |
| D16 | Names from Naman | No code. |
| D47 | Decode every swap router | `spot/routers.rs` decodes Uniswap SwapRouter (`exactInputSingle`, `exactInput`), SwapRouter02 (`exactInputSingle`, `exactInput`, v2 `swapExactTokensForTokens`), the Universal Router (`V3_SWAP_EXACT_IN`, `V2_SWAP_EXACT_IN`), PancakeSwap's V3 and v2 equivalents, and Aerodrome on Base. Only single-hop swaps from the order's input to its output verify. Under K02 the four venue kinds 0 to 3 sign; the Universal Router signs only with `payerIsUser = false`. |
| D63 | Exact min out | K02 requires `amountOutMinimum == floor` with no switch, and so does the adapter under `OrderAccount`. `allow_stricter_min_out` (default `false`) applies only to the legacy batch. |
| D73 | Refuse a starting allowance | `allow_starting_allowance` defaults to `false`; under `OrderAccount` it is always refused. |
| D74 | One exact credit per asset | `allow_split_delivery_credits` defaults to `false`. |
| D75 | K02 adds typed CCTP burn and portal calls; PancakeSwap v2 drops | `K02Abi::OrderAccountExecuteSwap` is the default and decodes `executeSwap`, `executeBurn` and `executeDeposit` at `53ebf9776`. `LegacyExecuteBatch` stays off by default, because removing it would delete the PancakeSwap v2, CCTP and fallback tests. |
| D76 | Aliased contract sender | `fallback::effective_base_caller` always applies the OP Stack alias, with no switch. `verify_k02_deposit` requires the Base account's `l1Counterpart` to be the L1 funded account, which K02 `53ebf9776` admits as a caller. |
| D85 | Entitlement = OIC reservation id | `verify_order_account` requires `mandate.entitlement == order.reservation_id`. |
| D86 | Mapping digest pinned per venue | The profile's `OrderAccountVenue::mapping_digest` must hash into the mandate's venue id. |
| D96 | One candidate digest | The spot binding compares `release0::candidate_digest`; the adapter's `spot::candidate_digest` computes the same value. |
| D97 | The owner signs one `ExecutorOrder` per action | `order_account` decodes the order in all three calls and rebuilds its digest. `check_mandate_authority` requires the owner's signature over the order, `order.mandate` equal to the mandate digest, and the order digest equal to the reserved one. |
| D100 | An EVM action's `payloadDigest` is the executed mandate digest | `check_mandate_authority` requires at least one action, each with `payloadDigest` equal to `mandateDigest`, `burnDigest` or `depositDigest`, as K02 `53ebf9776` does. |
| D113 (c) | The CCTP `destinationCaller` is zero; anyone may mint to the fixed recipient | `CallerPolicy::Anyone` with a zero caller verifies under the default `SpotPolicy`, and the OrderAccount burn fixture, its burn route and K02's `53ebf9776` burn vector use a zero caller. An order may still pin a relay with `CallerPolicy::Pinned`; that is a non-default case with its own tests. |

`SpotPolicy::default()` is the ruled setting.

## Not done here

* The uvm sidecar side of O03.02 (`wallet/eto-signer/src/protocol.rs`, `engine.rs`, `tests/sidecar.rs`) is off limits to this package; `mpc-reservations` owns `wallet/`. The cosign binding it needs is in place.
* W01 must re-check the recovered sender on the assembled transaction and record profile digests (O03.03 and O03.01).
* K02 owns the funded contract. The adapter matches `OrderAccount` at `53ebf9776`, and a new K02 revision needs the vector copies and the script rerun.
* The adapter checks that the order is the reserved one, owner-signed, naming the mandate, and that every action's `payloadDigest` is the mandate digest (D100). It does not check the actions' roles, `executor` or `nonceSlot`: K02 reads none of them. oic-cosign's shared check (`crates/cosign/src/mandate.rs`, D119) adds them for O01's `executor.rs`, O02's `release0.rs` and O05's `finalized_executor.rs`: exactly one EVM action naming the mandate digest, a D107 `grantId`, and the `NonceSlot` of the account the call targets at the mandate's `orderNonce`.
* PancakeSwap v2 drops from release 0 (D75); `OrderAccount` never calls it.
* K02's `DeliveryClaim` (K02.08) is an on-chain claim: an 11-field `Claim`, an id of `keccak256(abi.encode(TAG, chainid, contract, claim))`, provider-only staging and separate token and native beneficiaries. `spot/delivery.rs` (O03.09) is an off-chain state machine over credit evidence. It does not yet decode `DeliveryClaim` calls or events.
* Staffing, independent review and the BNB issuer, backing, mint-control and desk decisions (O03.07) need Naman.
