// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// TEST FIXTURES for services/chain-rpc/tests/evm_allowances.rs. Never
/// deployed outside a local anvil node.

/// An ERC-20 allowance table that can change without an `Approval` log, as
/// a non-conforming token or privileged token code can: the evidence path
/// must read allowances from state, not trust the logs alone.
contract SilentAllowanceToken {
    event Approval(address indexed owner, address indexed spender, uint256 value);

    mapping(address => mapping(address => uint256)) public allowance;

    function approve(address spender, uint256 value) external returns (bool) {
        allowance[msg.sender][spender] = value;
        emit Approval(msg.sender, spender, value);
        return true;
    }

    function approveSilently(address spender, uint256 value) external {
        allowance[msg.sender][spender] = value;
    }
}

/// The allowance half of Uniswap Permit2's AllowanceTransfer, with its exact
/// events, `allowance` getter and `approve`/`lockdown` signatures. The test
/// places this runtime code at Permit2's canonical address.
contract Permit2Allowances {
    struct PackedAllowance {
        uint160 amount;
        uint48 expiration;
        uint48 nonce;
    }

    struct TokenSpenderPair {
        address token;
        address spender;
    }

    event Approval(address indexed owner, address indexed token, address indexed spender, uint160 amount, uint48 expiration);
    event Lockdown(address indexed owner, address token, address spender);

    mapping(address => mapping(address => mapping(address => PackedAllowance))) public allowance;

    function approve(address token, address spender, uint160 amount, uint48 expiration) external {
        PackedAllowance storage a = allowance[msg.sender][token][spender];
        a.amount = amount;
        a.expiration = expiration;
        emit Approval(msg.sender, token, spender, amount, expiration);
    }

    function lockdown(TokenSpenderPair[] calldata approvals) external {
        for (uint256 i = 0; i < approvals.length; ++i) {
            allowance[msg.sender][approvals[i].token][approvals[i].spender].amount = 0;
            emit Lockdown(msg.sender, approvals[i].token, approvals[i].spender);
        }
    }
}

/// A one-facet EIP-2535 diamond: the loupe's `facetAddresses()` and a
/// fallback that delegates every other call. It sets no EIP-1967 slot and
/// is not a minimal proxy, so only the loupe reveals it.
contract MiniDiamond {
    address private immutable facet;

    constructor(address facet_) {
        facet = facet_;
    }

    function facetAddresses() external view returns (address[] memory facets) {
        facets = new address[](1);
        facets[0] = facet;
    }

    fallback() external {
        address f = facet;
        assembly {
            calldatacopy(0, 0, calldatasize())
            let ok := delegatecall(gas(), f, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch ok
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }
}

/// Emits `Approval`-shaped logs naming any owner and has no `allowance`
/// (every call to it reverts): what any contract can do to an enrolled
/// wallet. Such logs must not block evidence.
contract ApprovalSpoofer {
    event Approval(address indexed owner, address indexed spender, uint256 value);

    function spoof(address owner, address spender, uint256 value) external {
        emit Approval(owner, spender, value);
    }
}

/// Names the wallet in `Approval`-shaped logs and answers `allowance` with
/// 100 KB of data (`huge`) or by burning all its gas: neither may fail the
/// wallet's evidence or cost more than one bounded read.
contract HostileAllowance {
    event Approval(address indexed owner, address indexed spender, uint256 value);

    bool private immutable huge;

    constructor(bool huge_) {
        huge = huge_;
    }

    function spoof(address owner, address spender, uint256 value) external {
        emit Approval(owner, spender, value);
    }

    function allowance(address, address) external view returns (uint256) {
        if (huge) {
            assembly {
                return(0, 100000)
            }
        }
        uint256 i;
        while (gasleft() > 0) {
            ++i;
        }
        return i;
    }
}
