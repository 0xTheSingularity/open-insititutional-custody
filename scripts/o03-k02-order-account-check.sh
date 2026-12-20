#!/usr/bin/env bash
# O03.05 (0xTheSingularity/uvm#2451): run the EVM adapter's executeSwap
# calldata through K02's real OrderAccount in a Foundry simulator. Synthetic
# keys and mock tokens only; no chain. Not audited; never use with real funds.
#
#   scripts/o03-k02-order-account-check.sh            K02 at the default ref
#   UVM_REF=<sha> scripts/o03-k02-order-account-check.sh
#
# Needs `gh` with read access to 0xTheSingularity/uvm, `git` and `forge`.
# It copies OrderAccount.sol, DeliveryClaim.sol and OrderAccountMocks.sol from
# uvm at UVM_REF, pins forge-std v1.9.4 and OpenZeppelin v5.1.0 as K02's CI
# does, and reads contracts/test/vectors/o03_order_account_execute_swap.json
# (written by crates/adapter-evm/tests/spot_order_account.rs). It runs in a
# temporary directory and changes nothing in either repository.
set -euo pipefail

UVM_REF="${UVM_REF:-07d7634fc}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"
mkdir -p src test/order_account lib vectors
for f in src/OrderAccount.sol src/DeliveryClaim.sol test/order_account/OrderAccountMocks.sol; do
  gh api "repos/0xTheSingularity/uvm/contents/contracts/evm/$f?ref=$UVM_REF" -q .content | base64 -d > "$f"
done
git clone -q --depth 1 --branch v1.9.4 https://github.com/foundry-rs/forge-std lib/forge-std 2>/dev/null
git clone -q --depth 1 --branch v5.1.0 https://github.com/OpenZeppelin/openzeppelin-contracts lib/openzeppelin-contracts 2>/dev/null
printf '@openzeppelin/contracts/=lib/openzeppelin-contracts/contracts/\nforge-std/=lib/forge-std/src/\n' > remappings.txt
cat > foundry.toml <<'TOML'
[profile.default]
src = "src"
libs = ["lib"]
solc = "0.8.24"
optimizer = true
optimizer_runs = 200
via_ir = true
fs_permissions = [{access = "read", path = "./vectors"}]
TOML
cp "$ROOT/contracts/test/vectors/o03_order_account_execute_swap.json" vectors/
cat > test/AdapterCalldata.t.sol <<'SOL'
// SPDX-License-Identifier: MIT
// Runs OIC adapter-encoded executeSwap calldata through K02's real OrderAccount (uvm 193e43fb2).
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {OrderAccount} from "../src/OrderAccount.sol";
import {MockToken, MockRouter} from "./order_account/OrderAccountMocks.sol";

contract AdapterCalldataTest is Test {
    bytes data;
    OrderAccount.Mandate m;
    OrderAccount account;
    address executor = makeAddr("executor");
    address destination = address(0xdedEdEDeDEDeDeDeDedEDEDEDEDeDEdededeDE01);
    uint256 floor;

    function setUp() public {
        string memory j = vm.readFile("vectors/o03_order_account_execute_swap.json");
        data = vm.parseJsonBytes(j, ".calldata");
        floor = vm.parseUint(vm.parseJsonString(j, ".floor"));
        vm.chainId(vm.parseJsonUint(j, ".chainId"));
        vm.warp(1_700_000_000);
        bytes memory args = new bytes(data.length - 4);
        for (uint256 i; i < args.length; ++i) args[i] = data[i + 4];
        (OrderAccount.Mandate memory mm,,,) = abi.decode(args, (OrderAccount.Mandate, bytes, uint256, bytes));
        m = mm;
        deployCodeTo("OrderAccountMocks.sol:MockToken", abi.encode("USDC", uint8(6)), m.tokenIn);
        deployCodeTo("OrderAccountMocks.sol:MockToken", abi.encode("WETH", uint8(18)), m.tokenOut);
        deployCodeTo("OrderAccountMocks.sol:MockRouter", "", m.router);
        OrderAccount.Venue[] memory venues = new OrderAccount.Venue[](1);
        venues[0] =
            OrderAccount.Venue(m.venueKind, m.router, m.spender, m.pool, m.tokenIn, m.tokenOut, m.fee, m.mappingDigest);
        address owner = vm.parseJsonAddress(j, ".owner");
        deployCodeTo(
            "OrderAccount.sol:OrderAccount",
            abi.encode(
                owner,
                destination,
                executor,
                address(0),
                venues,
                new OrderAccount.BurnRoute[](0),
                new OrderAccount.PortalRoute[](0)
            ),
            m.account
        );
        account = OrderAccount(payable(m.account));
        assertEq(account.mandateDigest(m), vm.parseJsonBytes32(j, ".digest"));
        MockToken(m.tokenIn).mint(m.account, 100_000_000);
        MockToken(m.tokenOut).mint(m.router, 1_000 ether);
        MockRouter(m.router).setAmountOut(floor);
    }

    function test_adapterCalldataExecutes() public {
        vm.prank(executor);
        (bool ok, bytes memory ret) = m.account.call(data);
        assertTrue(ok, "executeSwap reverted");
        assertEq(abi.decode(ret, (uint256)), floor);
        assertEq(MockToken(m.tokenIn).balanceOf(m.feeRecipient), 100_000);
        assertEq(MockToken(m.tokenIn).allowance(m.account, m.spender), 0);
        assertEq(MockToken(m.tokenIn).balanceOf(m.account), 100_000_000 - 99_400_000 - 100_000);
        assertEq(account.consumedBy(m.entitlement), account.mandateDigest(m));
    }

    /// K02 07d7634fc: non-canonical outer calldata reverts NonCanonicalCalldata(),
    /// as the adapter refuses it. Nothing is consumed.
    function test_nonCanonicalOuterCalldataReverts() public {
        bytes[2] memory bad;
        bad[0] = bytes.concat(data, hex"00"); // trailing byte
        bad[1] = data;
        bad[1][bad[1].length - 1] = 0x01; // dirty padding after the venue call
        for (uint256 i; i < 2; ++i) {
            vm.prank(executor);
            (bool ok, bytes memory ret) = m.account.call(bad[i]);
            assertFalse(ok, i == 0 ? "trailing byte accepted" : "dirty padding accepted");
            assertEq(bytes4(ret), bytes4(keccak256("NonCanonicalCalldata()")));
        }
        assertEq(account.consumedBy(m.entitlement), bytes32(0));
    }

    /// A replay of the same calldata is refused by the account.
    function test_replayReverts() public {
        vm.startPrank(executor);
        (bool ok,) = m.account.call(data);
        assertTrue(ok);
        (ok,) = m.account.call(data);
        assertFalse(ok);
    }
}
SOL
forge test -vv
