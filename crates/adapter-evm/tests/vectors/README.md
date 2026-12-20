# Spot vectors (O03)

- `k02_order_account_mandate_v0.json` is a verbatim copy of uvm
  `contracts/evm/test/vectors/order_account_mandate_v0.json` at `a9eff9757`
  (branch `r0/pkg-evm-order-account`). K02 generated it with `cast`, which does
  not share code with this adapter or with K02's contract. It holds the three
  mandate digests and signatures and the exact call bytes for every venue kind,
  the burn and the deposit. Don't edit it here.
  Replace it when K02 publishes a new version.
- `contracts/test/vectors/o03_order_account_execute_swap.json` (in the
  Foundry project) is this adapter's `executeSwap` calldata for the Ethereum
  OrderAccount fixture. `tests/spot_order_account.rs` checks that the file
  matches the encoder. Regenerate it with
  `O03_WRITE_VECTORS=1 cargo test --locked -p oic-adapter-evm --test spot_order_account`.
- `o03_router_calls.json` holds one call per D47 router shape. Foundry's
  `cast calldata` and `cast abi-encode` wrote it, so it shares no code with
  this adapter. `tests/spot_routers.rs` decodes each call and requires the
  adapter to re-encode the same bytes. The Universal Router inputs are
  `cast abi-encode 'f(address,uint256,uint256,bytes,bool)' …` (V3) and
  `'f(address,uint256,uint256,address[],bool)'` (V2), and the v3 path is
  `cast concat-hex USDC 0x0001f4 WETH`.
