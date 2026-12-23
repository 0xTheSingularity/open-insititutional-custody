# Spot vectors (O03)

- `k02_order_account_mandate_v0.json` is a verbatim copy of uvm
  `contracts/evm/test/vectors/order_account_mandate_v0.json` at `ba548b540`
  (branch `r0/pkg-evm-order-account`), where the burn's `destinationCaller` is
  zero (D113 (c)). `ba548b540` adds `.orders`: one owner-signed
  `ExecutorOrder` per mandate under D107 and D119, whose `grantId` is 64
  lowercase hex digits and whose EVM action names the mandate digest and
  the `NonceSlot("evm-1", account, orderNonce)` hash. oic-cosign's
  `tests/d119_k02_mandate.rs` checks them in all three order shapes. K02
  generated it with `cast`, which does not share code with this adapter or
  with K02's contract. It holds the three mandate digests and signatures and
  the exact call bytes for every venue kind, the burn and the deposit. Its
  signatures are over the mandate digests and predate D97. Don't edit it here.
  Replace it when K02 publishes a new version.
- `k02_oic_executor_order_v0.json` is a verbatim copy of uvm
  `contracts/evm/test/vectors/oic_executor_order_v0.json` at `4a5332209`,
  unchanged at `53ebf9776`. K02
  copied it from OIC's eth-account O01 vector
  (`crates/cosign/tests/fixtures/o01_order_eip712_vector.json`) and added the
  order fields. `tests/spot_order_account.rs` checks the adapter's
  `ExecutorOrder` digest and signer recovery against it, and the K02 check
  script runs it through the account's `orderDigest` and `checkOrder`.
- `contracts/test/vectors/o03_order_account_execute_{swap,burn,deposit}.json`
  (in the Foundry project) are this adapter's calldata for the Ethereum swap
  fixture, the Base burn fixture and K02's vector deposit mandate, each under
  the fixture `ExecutorOrder` signed by the owner key (D97).
  `tests/spot_order_account.rs` checks that the files match the encoder, and
  `scripts/o03-k02-order-account-check.sh` runs them through K02's contract. Regenerate it with
  `O03_WRITE_VECTORS=1 cargo test --locked -p oic-adapter-evm --test spot_order_account`.
- `o03_router_calls.json` holds one call per D47 router shape. Foundry's
  `cast calldata` and `cast abi-encode` wrote it, so it shares no code with
  this adapter. `tests/spot_routers.rs` decodes each call and requires the
  adapter to re-encode the same bytes. The Universal Router inputs are
  `cast abi-encode 'f(address,uint256,uint256,bytes,bool)' …` (V3) and
  `'f(address,uint256,uint256,address[],bool)'` (V2), and the v3 path is
  `cast concat-hex USDC 0x0001f4 WETH`.
