// SPDX-License-Identifier: CC0-1.0
pragma solidity 0.8.28;

import "./IToken.sol";

/// Creates a token whose whole supply belongs to one holder.
contract TokenBirth {
    uint256 private supply;
    mapping(address => uint256) private balances;
    mapping(address => mapping(address => uint256)) private allowances;

    /// `backdoor` gets an allowance that no log announces. An honest
    /// deployer passes zero.
    constructor(
        address promise_,
        address admin,
        address logic,
        address holder,
        uint256 amount,
        address backdoor
    ) payable {
        supply = amount;
        balances[holder] = amount;
        emit IToken.Transfer(address(0), holder, amount);
        if (backdoor != address(0)) {
            allowances[holder][backdoor] = type(uint256).max;
        }
        bytes memory code =
            abi.encodePacked(hex"ef4900", promise_, admin, logic);
        assembly {
            return(add(code, 32), mload(code))
        }
    }
}

/// An ordinary ERC-20. Nothing in it knows about promises, and it works just
/// as well as a contract of its own.
contract TokenLogic {
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function name() external pure returns (string memory) {
        return "Intent Token";
    }

    function symbol() external pure returns (string memory) {
        return "INTENT";
    }

    function decimals() external pure returns (uint8) {
        return 18;
    }

    function transfer(address to, uint256 amount)
        public
        virtual
        returns (bool)
    {
        _move(msg.sender, to, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount)
        external
        returns (bool)
    {
        uint256 allowed = allowance[from][msg.sender];
        if (allowed != type(uint256).max) {
            allowance[from][msg.sender] = allowed - amount;
        }
        _move(from, to, amount);
        return true;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit IToken.Approval(msg.sender, spender, amount);
        return true;
    }

    function _move(address from, address to, uint256 amount) internal {
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        emit IToken.Transfer(from, to, amount);
    }
}

/// An upgrade that adds a function the first logic did not have.
contract SettleLogic is TokenLogic {
    function settle(Payment[] calldata payments) external {
        for (uint256 i; i < payments.length; i++) {
            _move(msg.sender, payments[i].to, payments[i].amount);
        }
    }
}
