// SPDX-License-Identifier: CC0-1.0
pragma solidity 0.8.28;

import "./IToken.sol";
import "./IVault.sol";

/// Creates an intent contract with empty storage.
contract EmptyBirth {
    constructor(address promise_, address admin, address logic) payable {
        bytes memory code =
            abi.encodePacked(hex"ef4900", promise_, admin, logic);
        assembly {
            return(add(code, 32), mload(code))
        }
    }
}

/// A market that sells a token for ether at a fixed rate, and delivers it to
/// whom the buyer names.
contract Pool {
    address immutable TOKEN;
    uint256 immutable RATE;

    constructor(address token, uint256 rate) {
        TOKEN = token;
        RATE = rate;
    }

    function swap(address to) external payable returns (uint256 amount) {
        amount = msg.value * RATE;
        IToken(TOKEN).transfer(to, amount);
    }
}

/// A market that trades one token for another at a fixed rate. It pays out
/// for the tokens that were sent to it in advance.
contract TokenPool {
    address immutable IN;
    address immutable OUT;
    uint256 immutable RATE;

    constructor(address in_, address out_, uint256 rate) {
        IN = in_;
        OUT = out_;
        RATE = rate;
    }

    function swap(address to) external returns (uint256 amount) {
        uint256 received = IToken(IN).balanceOf(address(this));
        amount = received * RATE;
        IToken(IN).transfer(address(0xdead), received);
        IToken(OUT).transfer(to, amount);
    }
}

struct Setup {
    address token;
    address admin;
    /// In parts per 1,000 of the tokens bought.
    uint256 fee;
}

/// Everything about the vault except how it trades.
abstract contract VaultLogic {
    mapping(address => uint256) public etherOf;
    uint256 internal etherTotal;
    mapping(address => uint256) public tokensOf;
    uint256 internal tokensTotal;

    address immutable TOKEN;
    address immutable ADMIN;
    uint256 immutable FEE;

    constructor(Setup memory setup) {
        TOKEN = setup.token;
        ADMIN = setup.admin;
        FEE = setup.fee;
    }

    function deposit() external payable virtual {
        etherOf[msg.sender] += msg.value;
        etherTotal += msg.value;
    }

    function withdraw(uint256 amount) external virtual {
        etherOf[msg.sender] -= amount;
        etherTotal -= amount;
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok, "payment");
    }

    function withdrawToken(uint256 amount) external virtual {
        tokensOf[msg.sender] -= amount;
        tokensTotal -= amount;
        IToken(TOKEN).transfer(msg.sender, amount);
    }

    function buy(uint256 maxEther, uint256) external virtual {
        uint256 before = _tokens();
        uint256 spent = _trade(maxEther);
        _book(spent, _tokens() - before);
    }

    function _book(uint256 spent, uint256 bought) internal {
        uint256 fee = (bought * FEE) / 1000;
        etherOf[msg.sender] -= spent;
        etherTotal -= spent;
        tokensOf[msg.sender] += bought - fee;
        tokensOf[ADMIN] += fee;
        tokensTotal += bought;
    }

    function _tokens() internal view returns (uint256) {
        return IToken(TOKEN).balanceOf(address(this));
    }

    /// Spend up to `maxEther` and return how much was spent.
    function _trade(uint256 maxEther) internal virtual returns (uint256);
}

/// Buy from one pool.
contract DirectRoute is VaultLogic {
    Pool immutable POOL;

    constructor(Setup memory setup, Pool pool) VaultLogic(setup) {
        POOL = pool;
    }

    function _trade(uint256 maxEther)
        internal
        virtual
        override
        returns (uint256)
    {
        POOL.swap{value: maxEther}(address(this));
        return maxEther;
    }
}

/// Buy another token first, and trade that one for the token.
contract TwoStepRoute is VaultLogic {
    Pool immutable FIRST;
    TokenPool immutable SECOND;

    constructor(Setup memory setup, Pool first, TokenPool second)
        VaultLogic(setup)
    {
        FIRST = first;
        SECOND = second;
    }

    function _trade(uint256 maxEther) internal override returns (uint256) {
        FIRST.swap{value: maxEther}(address(SECOND));
        SECOND.swap(address(this));
        return maxEther;
    }
}

/// Split the order over two pools.
contract SplitRoute is VaultLogic {
    Pool immutable FIRST;
    Pool immutable SECOND;

    constructor(Setup memory setup, Pool first, Pool second)
        VaultLogic(setup)
    {
        FIRST = first;
        SECOND = second;
    }

    function _trade(uint256 maxEther) internal override returns (uint256) {
        uint256 half = maxEther / 2;
        FIRST.swap{value: half}(address(this));
        SECOND.swap{value: maxEther - half}(address(this));
        return maxEther;
    }
}
