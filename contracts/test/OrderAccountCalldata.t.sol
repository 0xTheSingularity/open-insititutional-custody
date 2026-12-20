// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// O03.05 (0xTheSingularity/uvm#2451): the EVM adapter's K02
/// `OrderAccount.executeSwap` calldata, checked with solc's own ABI coder.
///
/// `test/vectors/o03_order_account_execute_swap.json` is written by
/// `crates/adapter-evm/tests/spot_order_account.rs` from the Ethereum
/// OrderAccount fixture. This test decodes it into K02's `ExecutorOrder` and
/// `Mandate` layouts, re-encodes it with `abi.encodeCall` and requires the
/// same bytes. It then rebuilds the mandate's EIP-712 digest from K02's type
/// string and domain, requires the order to name it (D97), rebuilds the
/// order's digest, recovers the owner with `ecrecover`, and repeats the
/// account's `_checkVenueCall` on the venue call. The structs and interface
/// below copy uvm `contracts/evm/src/OrderAccount.sol` at `53ebf9776`; K02
/// owns that contract. `scripts/o03-k02-order-account-check.sh` runs the same
/// calldata through K02's real contract.
///
/// Run: `forge test --root contracts --match-contract OrderAccountCalldata`

interface VmJson {
    function readFile(string calldata) external view returns (string memory);
    function parseJsonBytes(string calldata, string calldata) external pure returns (bytes memory);
    function parseJsonBytes32(string calldata, string calldata) external pure returns (bytes32);
    function parseJsonAddress(string calldata, string calldata) external pure returns (address);
    function parseJsonUint(string calldata, string calldata) external pure returns (uint256);
    function parseJsonString(string calldata, string calldata) external pure returns (string memory);
    function parseUint(string calldata) external pure returns (uint256);
}

/// K02's `ExecutorAction` and `ExecutorOrder` (D97), field for field.
struct ExecutorAction {
    uint8 role;
    bytes32 executor;
    bytes32 payloadDigest;
    bytes32 nonceSlot;
}

struct ExecutorOrder {
    string operation;
    bytes32 wallet;
    uint64 walletRevision;
    bytes32 mandate;
    bytes32 uihRoot;
    string grantId;
    uint64 actionExpiryHeight;
    ExecutorAction[] actions;
}

/// K02's `Mandate`, field for field.
struct Mandate {
    uint256 network;
    address account;
    uint64 grantId;
    bytes32 entitlement;
    bytes32 branch;
    uint64 orderNonce;
    uint8 venueKind;
    bytes32 mappingDigest;
    address router;
    address spender;
    address pool;
    address tokenIn;
    address tokenOut;
    uint24 fee;
    address recipient;
    uint256 maxIn;
    uint256 maxFee;
    address feeRecipient;
    uint256 minOut;
    uint256 netMinOut;
    uint256 maxOutsideCost;
    uint64 deadline;
}

struct ExactInputSingleParams {
    address tokenIn;
    address tokenOut;
    uint24 fee;
    address recipient;
    uint256 amountIn;
    uint256 amountOutMinimum;
    uint160 sqrtPriceLimitX96;
}

interface IOrderAccount {
    function executeSwap(
        ExecutorOrder calldata order,
        Mandate calldata m,
        bytes calldata signature,
        uint256 fee,
        bytes calldata venueCall
    ) external returns (uint256);
}

interface IExactInputSingleRouter {
    function exactInputSingle(ExactInputSingleParams calldata params) external payable returns (uint256);
}

/// Decodes calldata slices (memory has no slice syntax).
contract CalldataDecoder {
    function decodeExecuteSwap(bytes calldata data)
        external
        pure
        returns (Mandate memory, bytes memory, uint256, bytes memory)
    {
        (, Mandate memory m, bytes memory sig, uint256 fee, bytes memory call) =
            abi.decode(data[4:], (ExecutorOrder, Mandate, bytes, uint256, bytes));
        return (m, sig, fee, call);
    }

    function decodeOrder(bytes calldata data) external pure returns (ExecutorOrder memory o) {
        (o,,,,) = abi.decode(data[4:], (ExecutorOrder, Mandate, bytes, uint256, bytes));
    }

    function decodeVenueCall(bytes calldata data) external pure returns (bytes4, ExactInputSingleParams memory) {
        return (bytes4(data[:4]), abi.decode(data[4:], (ExactInputSingleParams)));
    }
}

contract OrderAccountCalldataTest {
    VmJson constant vm = VmJson(address(uint160(uint256(keccak256("hevm cheat code")))));

    bytes32 constant MANDATE_TYPEHASH = keccak256(
        "Mandate(uint256 network,address account,uint64 grantId,bytes32 entitlement,bytes32 branch,uint64 orderNonce,"
        "uint8 venueKind,bytes32 mappingDigest,address router,address spender,address pool,address tokenIn,"
        "address tokenOut,uint24 fee,address recipient,uint256 maxIn,uint256 maxFee,address feeRecipient,uint256 minOut,"
        "uint256 netMinOut,uint256 maxOutsideCost,uint64 deadline)"
    );
    bytes32 constant EXECUTOR_ACTION_TYPEHASH =
        keccak256("ExecutorAction(uint8 role,bytes32 executor,bytes32 payloadDigest,bytes32 nonceSlot)");
    bytes32 constant EXECUTOR_ORDER_TYPEHASH = keccak256(
        "ExecutorOrder(string operation,bytes32 wallet,uint64 walletRevision,bytes32 mandate,bytes32 uihRoot,"
        "string grantId,uint64 actionExpiryHeight,ExecutorAction[] actions)"
        "ExecutorAction(uint8 role,bytes32 executor,bytes32 payloadDigest,bytes32 nonceSlot)"
    );
    /// The value K02 publishes in `order_account_mandate_v0.json`.
    bytes32 constant K02_TYPEHASH = 0x2f6da7cd81ccc6741675bf59bbd74f2a03920ce0bc9cf1622f8e2dbee19694db;

    string json;
    CalldataDecoder dec = new CalldataDecoder();

    function setUp() public {
        json = vm.readFile("test/vectors/o03_order_account_execute_swap.json");
    }

    function test_selector_and_typehash_are_k02s() public pure {
        require(IOrderAccount.executeSwap.selector == bytes4(0x389404b2), "executeSwap selector");
        require(MANDATE_TYPEHASH == K02_TYPEHASH, "mandate typehash");
        require(IExactInputSingleRouter.exactInputSingle.selector == bytes4(0x04e45aaf), "exactInputSingle selector");
    }

    function test_solc_reencodes_the_adapter_calldata_byte_for_byte() public view {
        bytes memory data = vm.parseJsonBytes(json, ".calldata");
        (Mandate memory m, bytes memory sig, uint256 fee, bytes memory venueCall) = dec.decodeExecuteSwap(data);
        bytes memory again = abi.encodeCall(IOrderAccount.executeSwap, (dec.decodeOrder(data), m, sig, fee, venueCall));
        require(keccak256(again) == keccak256(data), "solc encoding differs from the adapter's");
    }

    function _orderDigest(ExecutorOrder memory o) internal pure returns (bytes32) {
        bytes32[] memory hashes = new bytes32[](o.actions.length);
        for (uint256 i; i < hashes.length; ++i) {
            ExecutorAction memory a = o.actions[i];
            hashes[i] = keccak256(abi.encode(EXECUTOR_ACTION_TYPEHASH, a.role, a.executor, a.payloadDigest, a.nonceSlot));
        }
        bytes32 structHash = keccak256(
            abi.encode(
                EXECUTOR_ORDER_TYPEHASH,
                keccak256(bytes(o.operation)),
                o.wallet,
                o.walletRevision,
                o.mandate,
                o.uihRoot,
                keccak256(bytes(o.grantId)),
                o.actionExpiryHeight,
                keccak256(abi.encodePacked(hashes))
            )
        );
        bytes32 domain = keccak256(
            abi.encode(keccak256("EIP712Domain(string name,string version)"), keccak256("UVM Executor Order"), keccak256("0-provisional"))
        );
        return keccak256(abi.encodePacked(hex"1901", domain, structHash));
    }

    /// D97: the order names the mandate digest, and the owner signed the order.
    function test_order_names_the_mandate_and_recovers_the_owner() public view {
        bytes memory data = vm.parseJsonBytes(json, ".calldata");
        (Mandate memory m, bytes memory sig,,) = dec.decodeExecuteSwap(data);
        require(m.network == vm.parseJsonUint(json, ".chainId"), "network");
        require(m.account == vm.parseJsonAddress(json, ".account"), "account");
        bytes32 domain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("UVM OrderAccount"),
                keccak256("0-provisional"),
                m.network,
                m.account
            )
        );
        bytes32 digest = keccak256(abi.encodePacked(hex"1901", domain, keccak256(abi.encode(MANDATE_TYPEHASH, m))));
        require(digest == vm.parseJsonBytes32(json, ".digest"), "digest");
        ExecutorOrder memory o = dec.decodeOrder(data);
        require(o.mandate == digest, "order names the executed mandate");
        digest = _orderDigest(o);
        require(digest == vm.parseJsonBytes32(json, ".orderDigest"), "order digest");
        require(sig.length == 65, "signature length");
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := mload(add(sig, 32))
            s := mload(add(sig, 64))
            v := byte(0, mload(add(sig, 96)))
        }
        require(uint256(s) <= 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0, "high s");
        require(ecrecover(digest, v, r, s) == vm.parseJsonAddress(json, ".owner"), "recovered owner");
    }

    /// K02 `_checkVenueCall` (amountOutMinimum == floor, D63), on the adapter's call.
    function test_venue_call_passes_the_accounts_check() public view {
        bytes memory data = vm.parseJsonBytes(json, ".calldata");
        (Mandate memory m,, uint256 fee, bytes memory venueCall) = dec.decodeExecuteSwap(data);
        require(venueCall.length == 4 + 7 * 32, "venue call length");
        (bytes4 sel, ExactInputSingleParams memory p) = dec.decodeVenueCall(venueCall);
        require(sel == IExactInputSingleRouter.exactInputSingle.selector, "selector");
        uint256 net = m.netMinOut + m.maxOutsideCost;
        uint256 floor = net > m.minOut ? net : m.minOut;
        require(floor == vm.parseUint(vm.parseJsonString(json, ".floor")), "floor");
        require(p.tokenIn == m.tokenIn && p.tokenOut == m.tokenOut && p.fee == m.fee, "route");
        require(m.venueKind == 1, "venue kind 1: SwapRouter02");
        require(p.recipient == m.recipient && p.recipient == m.account, "recipient");
        require(p.amountOutMinimum == floor, "floor (D63)");
        require(p.sqrtPriceLimitX96 == 0, "price limit");
        require(p.amountIn != 0 && p.amountIn <= m.maxIn, "input");
        require(fee <= m.maxFee, "fee");
    }
}
