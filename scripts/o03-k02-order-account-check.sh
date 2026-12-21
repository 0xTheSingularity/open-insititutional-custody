#!/usr/bin/env bash
# O03.05, O03.08, O03.10 (0xTheSingularity/uvm#2451, #2454, #2456): run the
# EVM adapter's executeSwap, executeBurn and executeDeposit calldata through
# K02's real OrderAccount in a Foundry simulator, under the owner-signed
# ExecutorOrder (D97), and check OIC's order vector against the account.
# Synthetic keys and mock tokens only; no chain. Not audited; never use with
# real funds.
#
#   scripts/o03-k02-order-account-check.sh            K02 at the default ref
#   UVM_REF=<sha> scripts/o03-k02-order-account-check.sh
#
# Needs `gh` with read access to 0xTheSingularity/uvm, `git` and `forge`.
# It copies OrderAccount.sol, DeliveryClaim.sol and OrderAccountMocks.sol from
# uvm at UVM_REF, pins forge-std v1.9.4 and OpenZeppelin v5.1.0 as K02's CI
# does, and reads contracts/test/vectors/o03_order_account_execute_{swap,burn,
# deposit}.json (written by crates/adapter-evm/tests/spot_order_account.rs)
# and crates/adapter-evm/tests/vectors/k02_oic_executor_order_v0.json. It runs
# in a temporary directory and changes nothing in either repository.
set -euo pipefail

UVM_REF="${UVM_REF:-53ebf9776}"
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
for v in swap burn deposit; do
  cp "$ROOT/contracts/test/vectors/o03_order_account_execute_$v.json" vectors/
done
cp "$ROOT/crates/adapter-evm/tests/vectors/k02_oic_executor_order_v0.json" vectors/
cat > test/AdapterCalldata.t.sol <<'SOL'
// SPDX-License-Identifier: MIT
// Runs OIC adapter-encoded OrderAccount calldata through K02's real contract.
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {OrderAccount} from "../src/OrderAccount.sol";
import {MockToken, MockRouter, MockTokenMessenger, MockPortal} from "./order_account/OrderAccountMocks.sol";

abstract contract AdapterVector is Test {
    address executor = makeAddr("executor");
    address destination = address(0xdedEdEDeDEDeDeDeDedEDEDEDEDeDEdededeDE01);
    string j;
    bytes data;

    function _load(string memory file) internal returns (bytes memory args) {
        j = vm.readFile(file);
        data = vm.parseJsonBytes(j, ".calldata");
        vm.chainId(vm.parseJsonUint(j, ".chainId"));
        vm.warp(1_700_000_000);
        args = new bytes(data.length - 4);
        for (uint256 i; i < args.length; ++i) args[i] = data[i + 4];
    }

    function _deploy(
        address at,
        OrderAccount.Venue[] memory venues,
        OrderAccount.BurnRoute[] memory burns,
        OrderAccount.PortalRoute[] memory portals
    ) internal returns (OrderAccount) {
        deployCodeTo(
            "OrderAccount.sol:OrderAccount",
            abi.encode(vm.parseJsonAddress(j, ".owner"), destination, executor, address(0), venues, burns, portals),
            at
        );
        return OrderAccount(payable(at));
    }

    /// D97: the account recomputes the order digest the adapter wrote and
    /// accepts the owner's signature over it.
    function _checkOrder(OrderAccount account, OrderAccount.ExecutorOrder memory o, bytes memory sig, bytes32 mandate)
        internal
        view
    {
        assertEq(o.mandate, mandate, "order names the mandate");
        assertEq(account.orderDigest(o), vm.parseJsonBytes32(j, ".orderDigest"), "order digest");
        assertEq(account.checkOrder(o, sig), vm.parseJsonBytes32(j, ".orderDigest"), "owner signature");
    }

    /// K02 07d7634fc: a trailing byte or dirty padding reverts NonCanonicalCalldata().
    function _nonCanonicalReverts(address account) internal {
        bytes[2] memory bad;
        bad[0] = bytes.concat(data, hex"00");
        bad[1] = data;
        bad[1][bad[1].length - 1] = 0x01;
        for (uint256 i; i < 2; ++i) {
            vm.prank(executor);
            (bool ok, bytes memory ret) = account.call(bad[i]);
            assertFalse(ok, i == 0 ? "trailing byte accepted" : "dirty padding accepted");
            assertEq(bytes4(ret), bytes4(keccak256("NonCanonicalCalldata()")));
        }
    }

    function _replayReverts(address account) internal {
        vm.startPrank(executor);
        (bool ok,) = account.call(data);
        assertTrue(ok, "first call");
        (ok,) = account.call(data);
        assertFalse(ok, "replay");
        vm.stopPrank();
    }
}

contract SelectorsTest is Test {
    function test_selectorsAreTheAdapters() public pure {
        assertEq(OrderAccount.executeSwap.selector, bytes4(0x389404b2));
        assertEq(OrderAccount.executeBurn.selector, bytes4(0x438420c0));
        assertEq(OrderAccount.executeDeposit.selector, bytes4(0x2cf00e62));
    }
}

/// The OIC eth-account order vector the adapter checks, against the account.
contract OicOrderVectorTest is Test {
    function test_accountDerivesOicDigestAndOwner() public {
        string memory j = vm.readFile("vectors/k02_oic_executor_order_v0.json");
        OrderAccount.ExecutorOrder memory o;
        o.operation = vm.parseJsonString(j, ".order.operation");
        o.wallet = vm.parseJsonBytes32(j, ".order.wallet");
        o.walletRevision = uint64(vm.parseJsonUint(j, ".order.walletRevision"));
        o.mandate = vm.parseJsonBytes32(j, ".order.mandate");
        o.uihRoot = vm.parseJsonBytes32(j, ".order.uihRoot");
        o.grantId = vm.parseJsonString(j, ".order.grantId");
        o.actionExpiryHeight = uint64(vm.parseJsonUint(j, ".order.actionExpiryHeight"));
        o.actions = new OrderAccount.ExecutorAction[](3);
        for (uint256 i; i < 3; ++i) {
            string memory a = string.concat(".order.actions[", vm.toString(i), "]");
            o.actions[i] = OrderAccount.ExecutorAction(
                uint8(vm.parseJsonUint(j, string.concat(a, ".role"))),
                vm.parseJsonBytes32(j, string.concat(a, ".executor")),
                vm.parseJsonBytes32(j, string.concat(a, ".payloadDigest")),
                vm.parseJsonBytes32(j, string.concat(a, ".nonceSlot"))
            );
        }
        OrderAccount account = new OrderAccount(
            vm.parseJsonAddress(j, ".owner"),
            address(1),
            address(2),
            address(0),
            new OrderAccount.Venue[](0),
            new OrderAccount.BurnRoute[](0),
            new OrderAccount.PortalRoute[](0)
        );
        assertEq(account.EXECUTOR_ORDER_DOMAIN(), vm.parseJsonBytes32(j, ".domain_separator"));
        assertEq(account.orderDigest(o), vm.parseJsonBytes32(j, ".digest"));
        assertEq(account.checkOrder(o, vm.parseJsonBytes(j, ".signature")), vm.parseJsonBytes32(j, ".digest"));
    }
}

contract SwapCalldataTest is AdapterVector {
    OrderAccount.ExecutorOrder o;
    OrderAccount.Mandate m;
    bytes sig;
    OrderAccount account;
    uint256 floor;

    function setUp() public {
        bytes memory args = _load("vectors/o03_order_account_execute_swap.json");
        floor = vm.parseUint(vm.parseJsonString(j, ".floor"));
        (OrderAccount.ExecutorOrder memory oo, OrderAccount.Mandate memory mm, bytes memory s,,) =
            abi.decode(args, (OrderAccount.ExecutorOrder, OrderAccount.Mandate, bytes, uint256, bytes));
        o = oo;
        m = mm;
        sig = s;
        deployCodeTo("OrderAccountMocks.sol:MockToken", abi.encode("USDC", uint8(6)), m.tokenIn);
        deployCodeTo("OrderAccountMocks.sol:MockToken", abi.encode("WETH", uint8(18)), m.tokenOut);
        deployCodeTo("OrderAccountMocks.sol:MockRouter", "", m.router);
        OrderAccount.Venue[] memory venues = new OrderAccount.Venue[](1);
        venues[0] =
            OrderAccount.Venue(m.venueKind, m.router, m.spender, m.pool, m.tokenIn, m.tokenOut, m.fee, m.mappingDigest);
        account = _deploy(m.account, venues, new OrderAccount.BurnRoute[](0), new OrderAccount.PortalRoute[](0));
        assertEq(account.mandateDigest(m), vm.parseJsonBytes32(j, ".digest"));
        MockToken(m.tokenIn).mint(m.account, 100_000_000);
        MockToken(m.tokenOut).mint(m.router, 1_000 ether);
        MockRouter(m.router).setAmountOut(floor);
    }

    function test_adapterCalldataExecutes() public {
        _checkOrder(account, o, sig, account.mandateDigest(m));
        vm.prank(executor);
        (bool ok, bytes memory ret) = m.account.call(data);
        assertTrue(ok, "executeSwap reverted");
        assertEq(abi.decode(ret, (uint256)), floor);
        assertEq(MockToken(m.tokenIn).balanceOf(m.feeRecipient), 100_000);
        assertEq(MockToken(m.tokenIn).allowance(m.account, m.spender), 0);
        assertEq(MockToken(m.tokenIn).balanceOf(m.account), 100_000_000 - 99_400_000 - 100_000);
        assertEq(account.consumedBy(m.entitlement), account.mandateDigest(m));
    }

    function test_nonCanonicalOuterCalldataReverts() public {
        _nonCanonicalReverts(m.account);
        assertEq(account.consumedBy(m.entitlement), bytes32(0));
    }

    function test_replayReverts() public {
        _replayReverts(m.account);
    }

    /// The same call with the order changed after signing: BadOrderSignature.
    function test_changedOrderReverts() public {
        OrderAccount.ExecutorOrder memory changed = o;
        changed.actionExpiryHeight += 1;
        (, OrderAccount.Mandate memory mm, bytes memory s, uint256 fee, bytes memory call) = abi.decode(
            _args(), (OrderAccount.ExecutorOrder, OrderAccount.Mandate, bytes, uint256, bytes)
        );
        vm.prank(executor);
        vm.expectRevert(OrderAccount.BadOrderSignature.selector);
        account.executeSwap(changed, mm, s, fee, call);
    }

    function _args() internal view returns (bytes memory args) {
        args = new bytes(data.length - 4);
        for (uint256 i; i < args.length; ++i) args[i] = data[i + 4];
    }
}

contract BurnCalldataTest is AdapterVector {
    OrderAccount.ExecutorOrder o;
    OrderAccount.BurnMandate m;
    bytes sig;
    OrderAccount account;

    function setUp() public {
        bytes memory args = _load("vectors/o03_order_account_execute_burn.json");
        (OrderAccount.ExecutorOrder memory oo, OrderAccount.BurnMandate memory mm, bytes memory s) =
            abi.decode(args, (OrderAccount.ExecutorOrder, OrderAccount.BurnMandate, bytes));
        o = oo;
        m = mm;
        sig = s;
        deployCodeTo("OrderAccountMocks.sol:MockToken", abi.encode("USDC", uint8(6)), m.burnToken);
        deployCodeTo("OrderAccountMocks.sol:MockTokenMessenger", "", m.messenger);
        OrderAccount.BurnRoute[] memory burns = new OrderAccount.BurnRoute[](1);
        burns[0] = OrderAccount.BurnRoute(m.messenger, m.burnToken, m.destinationDomain, m.mintRecipient, m.destinationCaller);
        account = _deploy(m.account, new OrderAccount.Venue[](0), burns, new OrderAccount.PortalRoute[](0));
        assertEq(account.burnDigest(m), vm.parseJsonBytes32(j, ".digest"));
        MockToken(m.burnToken).mint(m.account, m.amount + 1);
    }

    function test_adapterCalldataExecutes() public {
        _checkOrder(account, o, sig, account.burnDigest(m));
        vm.prank(executor);
        (bool ok,) = m.account.call(data);
        assertTrue(ok, "executeBurn reverted");
        assertEq(MockToken(m.burnToken).balanceOf(m.account), 1);
        assertEq(MockToken(m.burnToken).allowance(m.account, m.messenger), 0);
        assertEq(MockTokenMessenger(m.messenger).calls(), 1);
        assertEq(MockTokenMessenger(m.messenger).allowanceDuringCall(), m.amount);
        assertEq(account.consumedBy(m.entitlement), account.burnDigest(m));
    }

    function test_nonCanonicalOuterCalldataReverts() public {
        _nonCanonicalReverts(m.account);
        assertEq(account.consumedBy(m.entitlement), bytes32(0));
    }

    function test_replayReverts() public {
        _replayReverts(m.account);
    }
}

contract DepositCalldataTest is AdapterVector {
    OrderAccount.ExecutorOrder o;
    OrderAccount.DepositMandate m;
    bytes sig;
    bytes l2data;
    OrderAccount account;

    function setUp() public {
        bytes memory args = _load("vectors/o03_order_account_execute_deposit.json");
        (OrderAccount.ExecutorOrder memory oo, OrderAccount.DepositMandate memory mm, bytes memory s, bytes memory d) =
            abi.decode(args, (OrderAccount.ExecutorOrder, OrderAccount.DepositMandate, bytes, bytes));
        o = oo;
        m = mm;
        sig = s;
        l2data = d;
        deployCodeTo("OrderAccountMocks.sol:MockPortal", "", m.portal);
        OrderAccount.PortalRoute[] memory portals = new OrderAccount.PortalRoute[](1);
        portals[0] = OrderAccount.PortalRoute(m.portal, m.to);
        account = _deploy(m.account, new OrderAccount.Venue[](0), new OrderAccount.BurnRoute[](0), portals);
        assertEq(account.depositDigest(m), vm.parseJsonBytes32(j, ".digest"));
    }

    function test_adapterCalldataExecutes() public {
        _checkOrder(account, o, sig, account.depositDigest(m));
        vm.prank(executor);
        (bool ok,) = m.account.call(data);
        assertTrue(ok, "executeDeposit reverted");
        assertEq(MockPortal(m.portal).depositCount(), 1);
        MockPortal.Deposit memory d = MockPortal(m.portal).deposit(0);
        assertEq(d.from, m.account);
        assertEq(d.to, m.to);
        assertEq(d.value, m.value);
        assertEq(d.gasLimit, m.gasLimit);
        assertFalse(d.isCreation);
        assertEq(d.data, l2data);
        assertEq(account.consumedBy(m.entitlement), account.depositDigest(m));
    }

    function test_nonCanonicalOuterCalldataReverts() public {
        _nonCanonicalReverts(m.account);
        assertEq(account.consumedBy(m.entitlement), bytes32(0));
    }

    function test_replayReverts() public {
        _replayReverts(m.account);
    }
}
SOL
forge test -vv
