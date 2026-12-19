// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// TEST FIXTURES for O03.05 (0xTheSingularity/uvm#2451). Never deployed.
///
/// LEGACY: this is the shape behind `K02Abi::LegacyExecuteBatch`. The
/// adapter's default is K02's `OrderAccount.executeSwap`; see
/// `OrderAccountCalldata.t.sol`.
///
/// `SpotExecutorFixture` is the reference shape of the K02 funded-contract
/// action the EVM adapter decodes (`crates/adapter-evm/src/spot/action.rs`):
/// `execute(bytes32 reservationId, uint256 deadline, Call[] calls)`. It
/// reverts after the deadline or on a reused reservation, runs the calls,
/// and then requires every allowance an `approve` in the batch granted to be
/// zero again. It is a fixture, not the reviewed K02 contract (K02 owns
/// that).
///
/// Run: `forge test --root contracts`

interface Vm {
    function warp(uint256) external;
    function expectRevert() external;
    function load(address, bytes32) external view returns (bytes32);
}

contract FixtureToken {
    mapping(address => uint256) public balanceOf;
    // Slot 1: read directly in the tests.
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 v) external {
        balanceOf[to] += v;
    }

    function approve(address spender, uint256 v) external returns (bool) {
        allowance[msg.sender][spender] = v;
        return true;
    }

    function transfer(address to, uint256 v) external returns (bool) {
        balanceOf[msg.sender] -= v;
        balanceOf[to] += v;
        return true;
    }

    function transferFrom(address from, address to, uint256 v) external returns (bool) {
        allowance[from][msg.sender] -= v;
        balanceOf[from] -= v;
        balanceOf[to] += v;
        return true;
    }
}

/// SwapRouter02's `exactInputSingle` shape, priced at a fixed rate.
contract FixtureRouter {
    struct ExactInputSingleParams {
        address tokenIn;
        address tokenOut;
        uint24 fee;
        address recipient;
        uint256 amountIn;
        uint256 amountOutMinimum;
        uint160 sqrtPriceLimitX96;
    }

    uint256 public outPerIn;
    bool public forceRevert;
    /// Pull less than approved, leaving a residual allowance behind.
    uint256 public shortPull;

    constructor(uint256 rate) {
        outPerIn = rate;
    }

    function set(bool revert_, uint256 short) external {
        forceRevert = revert_;
        shortPull = short;
    }

    function exactInputSingle(ExactInputSingleParams calldata p) external payable returns (uint256 out) {
        require(!forceRevert, "forced revert");
        uint256 pulled = p.amountIn - shortPull;
        FixtureToken(p.tokenIn).transferFrom(msg.sender, address(this), pulled);
        out = pulled * outPerIn;
        require(out >= p.amountOutMinimum, "insufficient output");
        FixtureToken(p.tokenOut).transfer(p.recipient, out);
    }
}

contract SpotExecutorFixture {
    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    address public immutable executor;
    mapping(bytes32 => bool) public used;

    constructor(address executor_) {
        executor = executor_;
    }

    function execute(bytes32 reservationId, uint256 deadline, Call[] calldata calls) external payable {
        require(msg.sender == executor, "not executor");
        require(block.timestamp <= deadline, "expired");
        require(!used[reservationId], "reservation used");
        used[reservationId] = true;
        address[] memory tokens = new address[](calls.length);
        address[] memory spenders = new address[](calls.length);
        uint256 n;
        for (uint256 i = 0; i < calls.length; ++i) {
            bytes calldata d = calls[i].data;
            if (d.length == 68 && bytes4(d[:4]) == FixtureToken.approve.selector) {
                tokens[n] = calls[i].target;
                spenders[n] = abi.decode(d[4:36], (address));
                ++n;
            }
            (bool ok, bytes memory ret) = calls[i].target.call{value: calls[i].value}(d);
            if (!ok) {
                assembly {
                    revert(add(ret, 32), mload(ret))
                }
            }
        }
        for (uint256 i = 0; i < n; ++i) {
            require(FixtureToken(tokens[i]).allowance(address(this), spenders[i]) == 0, "residual allowance");
        }
    }
}

contract SpotExecutorTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    uint256 constant AMOUNT = 100e6;
    uint256 constant RATE = 3e8; // 100 USDC (6 dp) -> 0.03 WETH (18 dp)
    uint256 constant DEADLINE = 1_800_000_000;
    bytes32 constant RESERVATION = bytes32(uint256(0x52));

    FixtureToken usdc;
    FixtureToken weth;
    FixtureRouter router;
    SpotExecutorFixture funded;

    function setUp() public {
        usdc = new FixtureToken();
        weth = new FixtureToken();
        router = new FixtureRouter(RATE);
        funded = new SpotExecutorFixture(address(this));
        usdc.mint(address(funded), AMOUNT);
        weth.mint(address(router), 1e18);
        vm.warp(DEADLINE - 60);
    }

    /// Storage read of `token.allowance[owner][spender]`, independent of the getter.
    function storedAllowance(FixtureToken token, address owner, address spender) internal view returns (uint256) {
        bytes32 inner = keccak256(abi.encode(owner, uint256(1)));
        return uint256(vm.load(address(token), keccak256(abi.encode(spender, inner))));
    }

    function swapCall(uint256 minOut) internal view returns (bytes memory) {
        return abi.encodeWithSelector(
            FixtureRouter.exactInputSingle.selector,
            FixtureRouter.ExactInputSingleParams(address(usdc), address(weth), 500, address(funded), AMOUNT, minOut, 0)
        );
    }

    function sequence(uint256 approveAmount, bool clear, uint256 minOut) internal view returns (SpotExecutorFixture.Call[] memory calls) {
        calls = new SpotExecutorFixture.Call[](clear ? 3 : 2);
        calls[0] = SpotExecutorFixture.Call(address(usdc), 0, abi.encodeWithSelector(FixtureToken.approve.selector, address(router), approveAmount));
        calls[1] = SpotExecutorFixture.Call(address(router), 0, swapCall(minOut));
        if (clear) {
            calls[2] = SpotExecutorFixture.Call(address(usdc), 0, abi.encodeWithSelector(FixtureToken.approve.selector, address(router), 0));
        }
    }

    function assertUntouched() internal view {
        require(storedAllowance(usdc, address(funded), address(router)) == 0, "allowance not zero");
        require(usdc.balanceOf(address(funded)) == AMOUNT, "input moved");
        require(weth.balanceOf(address(funded)) == 0, "output credited");
    }

    function test_success_leaves_zero_allowance_and_exact_deltas() public {
        require(storedAllowance(usdc, address(funded), address(router)) == 0, "starts at zero");
        funded.execute(RESERVATION, DEADLINE, sequence(AMOUNT, true, AMOUNT * RATE));
        require(storedAllowance(usdc, address(funded), address(router)) == 0, "allowance not zero");
        require(usdc.balanceOf(address(funded)) == 0, "input delta");
        require(weth.balanceOf(address(funded)) == AMOUNT * RATE, "output delta");
    }

    function test_forced_revert_leaves_zero_allowance_and_no_deltas() public {
        router.set(true, 0);
        vm.expectRevert();
        funded.execute(RESERVATION, DEADLINE, sequence(AMOUNT, true, AMOUNT * RATE));
        assertUntouched();
        require(!funded.used(RESERVATION), "reservation stays unspent after a revert");
    }

    function test_expired_action_leaves_zero_allowance_and_no_deltas() public {
        vm.warp(DEADLINE + 1);
        vm.expectRevert();
        funded.execute(RESERVATION, DEADLINE, sequence(AMOUNT, true, AMOUNT * RATE));
        assertUntouched();
    }

    function test_insufficient_output_reverts() public {
        vm.expectRevert();
        funded.execute(RESERVATION, DEADLINE, sequence(AMOUNT, true, AMOUNT * RATE + 1));
        assertUntouched();
    }

    function test_missing_clearance_with_residual_reverts() public {
        router.set(false, 1);
        vm.expectRevert();
        funded.execute(RESERVATION, DEADLINE, sequence(AMOUNT, false, 0));
        assertUntouched();
        // The same partial pull with the clearance call leaves nothing behind.
        funded.execute(RESERVATION, DEADLINE, sequence(AMOUNT, true, 0));
        require(storedAllowance(usdc, address(funded), address(router)) == 0, "allowance not zero");
        require(usdc.balanceOf(address(funded)) == 1, "one unit not pulled");
    }

    function test_reused_reservation_reverts() public {
        usdc.mint(address(funded), AMOUNT);
        funded.execute(RESERVATION, DEADLINE, sequence(AMOUNT, true, 0));
        vm.expectRevert();
        funded.execute(RESERVATION, DEADLINE, sequence(AMOUNT, true, 0));
    }

    function test_only_the_executor_may_call() public {
        SpotExecutorFixture other = new SpotExecutorFixture(address(0xBEEF));
        vm.expectRevert();
        other.execute(RESERVATION, DEADLINE, sequence(AMOUNT, true, 0));
    }

    /// The calldata the Rust decoder reads for this shape: selector 0x52f7ee26.
    function test_execute_selector_matches_the_adapter() public pure {
        require(SpotExecutorFixture.execute.selector == bytes4(0x52f7ee26), "selector");
        require(FixtureRouter.exactInputSingle.selector == bytes4(0x04e45aaf), "router selector");
    }
}
