# Spot vectors (O03)

- `k02_order_account_mandate_v0.json` is a verbatim copy of uvm
  `contracts/evm/test/vectors/order_account_mandate_v0.json` at `193e43fb2`
  (branch `r0/pkg-evm-order-account`). K02 generated it with `cast`, which does
  not share code with this adapter or with K02's contract. Don't edit it here.
  Replace it when K02 publishes a new version.
- `contracts/test/vectors/o03_order_account_execute_swap.json` (in the
  Foundry project) is this adapter's `executeSwap` calldata for the Ethereum
  OrderAccount fixture. `tests/spot_order_account.rs` checks that the file
  matches the encoder. Regenerate it with
  `O03_WRITE_VECTORS=1 cargo test --locked -p oic-adapter-evm --test spot_order_account`.
