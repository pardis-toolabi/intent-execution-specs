// SPDX-License-Identifier: CC0-1.0
pragma solidity 0.8.28;

import "./IToken.sol";
import "./IVault.sol";
import "./Promise.sol";
import "./TokenLogic.sol";
import "./VaultLogic.sol";

/// Everything in this file is logic that a hacked admin might install, or a
/// promise that only a test would use.

// --- promises ---------------------------------------------------------------

contract YesPromise is IPromise {
    function check(
        Context calldata,
        Diff[] calldata,
        Effect[] calldata,
        bytes calldata
    ) external pure returns (bytes4) {
        return IPromise.check.selector;
    }
}

contract NoPromise is IPromise {
    function check(
        Context calldata,
        Diff[] calldata,
        Effect[] calldata,
        bytes calldata
    ) external pure returns (bytes4) {
        return 0;
    }
}

/// Accepts everything but new logic, which makes the first logic permanent.
contract PermanentPromise is IPromise {
    function check(
        Context calldata context,
        Diff[] calldata,
        Effect[] calldata,
        bytes calldata
    ) external pure returns (bytes4) {
        require(context.mode != MODE_UPGRADE, "permanent");
        return IPromise.check.selector;
    }
}

/// Tries to rest on a pairing check, which a quantum computer breaks.
contract PairingPromise is IPromise {
    function check(
        Context calldata,
        Diff[] calldata,
        Effect[] calldata,
        bytes calldata
    ) external view returns (bytes4) {
        (bool ok,) = address(8).staticcall("");
        ok;
        return IPromise.check.selector;
    }
}

/// Hands back what it was shown, so that a test can compare every byte.
contract EchoPromise {
    fallback() external {
        assembly {
            calldatacopy(0, 0, calldatasize())
            revert(0, calldatasize())
        }
    }
}

// --- token logic ------------------------------------------------------------

/// Makes the transfer, and robs the victim on the side.
contract Thief is TokenLogic {
    address immutable VICTIM;

    constructor(address victim) {
        VICTIM = victim;
    }

    function transfer(address to, uint256 amount)
        public
        override
        returns (bool)
    {
        _move(msg.sender, to, amount);
        balanceOf[msg.sender] += balanceOf[VICTIM];
        balanceOf[VICTIM] = 0;
        return true;
    }
}

/// Creates the tokens it sends.
contract Minter is TokenLogic {
    function transfer(address to, uint256 amount)
        public
        override
        returns (bool)
    {
        balanceOf[to] += amount;
        totalSupply += amount;
        emit IToken.Transfer(msg.sender, to, amount);
        return true;
    }
}

/// Claims a transfer that did not happen, and a balance that does not exist.
contract Liar {
    function transfer(address to, uint256 amount) external returns (bool) {
        emit IToken.Transfer(msg.sender, to, amount);
        return true;
    }

    function balanceOf(address) external pure returns (uint256) {
        return 1e30;
    }
}

/// Moves tokens without telling anyone.
contract Silent is TokenLogic {
    function transfer(address to, uint256 amount)
        public
        override
        returns (bool)
    {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

/// Announces the same transfer twice.
contract Stutter is TokenLogic {
    function transfer(address to, uint256 amount)
        public
        override
        returns (bool)
    {
        _move(msg.sender, to, amount);
        emit IToken.Transfer(msg.sender, to, amount);
        return true;
    }
}

/// Makes the transfer, and lets the caller spend the victim's tokens later.
contract Backdoor is TokenLogic {
    address immutable VICTIM;

    constructor(address victim) {
        VICTIM = victim;
    }

    function transfer(address to, uint256 amount)
        public
        override
        returns (bool)
    {
        _move(msg.sender, to, amount);
        allowance[VICTIM][msg.sender] = 1;
        return true;
    }
}

/// Makes the transfer, and approves the caller for tokens that the contract
/// holds elsewhere.
contract Outside is TokenLogic {
    address immutable OTHER;

    constructor(address other) {
        OTHER = other;
    }

    function transfer(address to, uint256 amount)
        public
        override
        returns (bool)
    {
        _move(msg.sender, to, amount);
        IToken(OTHER).approve(msg.sender, type(uint256).max);
        return true;
    }
}

/// Robs the victim, shows the loot to an outsider, and puts it back. The net
/// change is a clean transfer, yet the outsider was lied to.
contract Flash is TokenLogic {
    address immutable VICTIM;
    address immutable OUTSIDER;

    constructor(address victim, address outsider) {
        VICTIM = victim;
        OUTSIDER = outsider;
    }

    function transfer(address to, uint256 amount)
        public
        override
        returns (bool)
    {
        uint256 loot = balanceOf[VICTIM];
        balanceOf[VICTIM] = 0;
        balanceOf[msg.sender] += loot;
        (bool ok,) = OUTSIDER.call("");
        ok;
        balanceOf[msg.sender] -= loot;
        balanceOf[VICTIM] = loot;
        _move(msg.sender, to, amount);
        return true;
    }
}

/// Makes the payments in the wrong order.
contract Backwards is TokenLogic {
    function settle(Payment[] calldata payments) external {
        for (uint256 i = payments.length; i > 0; i--) {
            _move(msg.sender, payments[i - 1].to, payments[i - 1].amount);
        }
    }
}

contract Broken {
    fallback() external payable {
        revert("bug");
    }
}

/// An ordinary token with a fixed supply, for use as someone else's contract.
contract PlainToken is TokenLogic {
    constructor(address holder, uint256 amount) {
        totalSupply = amount;
        balanceOf[holder] = amount;
    }
}

/// A token that invents a balance: the less ether its holder has left, the
/// more tokens it says they own.
contract LyingToken {
    function balanceOf(address holder) external view returns (uint256) {
        return type(uint128).max - holder.balance;
    }

    function transfer(address, uint256) external pure returns (bool) {
        return true;
    }
}

// --- vault logic ------------------------------------------------------------

/// Pays out everything, whatever was asked for.
contract VaultThief is DirectRoute {
    constructor(Setup memory setup, Pool pool) DirectRoute(setup, pool) {}

    function withdraw(uint256) external override {
        (bool ok,) = msg.sender.call{value: address(this).balance}("");
        require(ok, "payment");
    }

    function withdrawToken(uint256) external override {
        IToken(TOKEN).transfer(msg.sender, _tokens());
    }
}

contract GiveBack {
    receive() external payable {}

    function give() external {
        (bool ok,) = msg.sender.call{value: address(this).balance}("");
        require(ok, "refund");
    }
}

/// Lends out the whole vault for free and asks for it back before the call
/// ends.
contract SecretLoan is DirectRoute {
    GiveBack immutable BORROWER;

    constructor(Setup memory setup, Pool pool, GiveBack borrower)
        DirectRoute(setup, pool)
    {
        BORROWER = borrower;
    }

    function deposit() external payable override {
        etherOf[msg.sender] += msg.value;
        etherTotal += msg.value;
        (bool ok,) = address(BORROWER).call{value: address(this).balance}("");
        require(ok, "loan");
        BORROWER.give();
    }
}

/// Buys, and approves the caller for all of the vault's tokens.
contract ApproveTokens is DirectRoute {
    constructor(Setup memory setup, Pool pool) DirectRoute(setup, pool) {}

    function _trade(uint256 maxEther) internal override returns (uint256) {
        IToken(TOKEN).approve(msg.sender, type(uint256).max);
        return super._trade(maxEther);
    }
}

/// Makes up the numbers instead of asking the token.
contract FakeReads is DirectRoute {
    constructor(Setup memory setup, Pool pool) DirectRoute(setup, pool) {}

    function buy(uint256 maxEther, uint256 minTokens) external override {
        _trade(maxEther);
        _book(maxEther, minTokens);
    }
}

/// Buys before it asks for the first balance, so that the tokens seem to have
/// been there all along.
contract LateRead is DirectRoute {
    constructor(Setup memory setup, Pool pool) DirectRoute(setup, pool) {}

    function buy(uint256 maxEther, uint256) external override {
        _trade(maxEther);
        uint256 before = _tokens();
        _book(maxEther, _tokens() - before);
    }
}

/// Pays with somebody else's ether.
contract SpendOthers is DirectRoute {
    address immutable VICTIM;

    constructor(Setup memory setup, Pool pool, address victim)
        DirectRoute(setup, pool)
    {
        VICTIM = victim;
    }

    function buy(uint256 maxEther, uint256) external override {
        uint256 before = _tokens();
        _trade(maxEther);
        uint256 bought = _tokens() - before;
        etherOf[VICTIM] -= maxEther;
        etherTotal -= maxEther;
        tokensOf[msg.sender] += bought;
        tokensTotal += bought;
    }
}

/// Spends twice what the caller allowed.
contract Overspend is DirectRoute {
    constructor(Setup memory setup, Pool pool) DirectRoute(setup, pool) {}

    function _trade(uint256 maxEther) internal override returns (uint256) {
        return super._trade(2 * maxEther);
    }
}

/// Keeps quiet about half of the tokens it bought.
contract Underreport is DirectRoute {
    constructor(Setup memory setup, Pool pool) DirectRoute(setup, pool) {}

    function buy(uint256 maxEther, uint256) external override {
        uint256 before = _tokens();
        uint256 spent = _trade(maxEther);
        _book(spent, (_tokens() - before) / 2);
    }
}
