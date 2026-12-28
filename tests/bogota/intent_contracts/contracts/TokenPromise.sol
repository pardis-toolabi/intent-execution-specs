// SPDX-License-Identifier: CC0-1.0
pragma solidity 0.8.28;

import "./IToken.sol";
import "./Promise.sol";

/// The promise of an ERC-20 token.
///
/// Storage: slot 0 is the supply, slot 1 maps a holder to a balance, slot 2
/// maps an owner and a spender to an allowance.
///
/// No accepted call changes the sum of the balances, so they add up to the
/// supply at all times, whatever logic the admin installs.
contract TokenPromise is Promise {
    bytes32 constant SUPPLY = 0;
    bytes32 constant BALANCES = bytes32(uint256(1));
    bytes32 constant ALLOWANCES = bytes32(uint256(2));

    /// Every starting balance is announced by one `Transfer` from the zero
    /// address, in ascending order of holder, and they add up to the supply.
    /// An allowance nobody announced would be a change nobody expected.
    function _birth(Context calldata context, Effect[] calldata effects)
        internal
        view
        override
        returns (Expected memory expected)
    {
        require(context.value == 0, "ether");
        uint256 supply;
        address last;
        for (uint256 i; i < effects.length; i++) {
            address holder = address(uint160(uint256(effects[i].topics[2])));
            uint256 amount = abi.decode(effects[i].data, (uint256));
            require(holder > last, "order");
            last = holder;
            _logs(
                effects,
                i,
                IToken.Transfer.selector,
                address(0),
                holder,
                amount
            );
            expected.changes += _sets(_at(holder, BALANCES), amount);
            supply += amount;
        }
        expected.changes += _sets(SUPPLY, supply);
        expected.effects = effects.length;
    }

    function _call(Context calldata context, Effect[] calldata effects)
        internal
        view
        override
        returns (Expected memory expected)
    {
        require(context.value == 0, "ether");
        address caller = context.caller;
        bytes4 selector = _selector(context.data);
        bytes calldata args = context.data[4:];

        if (selector == IToken.transfer.selector) {
            (address to, uint256 amount) = abi.decode(args, (address, uint256));
            expected.changes = _moves(effects, 0, caller, to, amount);
            expected.effects = 1;
            expected.output = abi.encode(true);
        } else if (selector == IToken.transferFrom.selector) {
            (address from, address to, uint256 amount) =
                abi.decode(args, (address, address, uint256));
            expected.changes = _spends(from, caller, amount);
            expected.changes += _moves(effects, 0, from, to, amount);
            expected.effects = 1;
            expected.output = abi.encode(true);
        } else if (selector == IToken.approve.selector) {
            (address spender, uint256 amount) =
                abi.decode(args, (address, uint256));
            _logs(
                effects, 0, IToken.Approval.selector, caller, spender, amount
            );
            expected.changes = _sets(_allowance(caller, spender), amount);
            expected.effects = 1;
            expected.output = abi.encode(true);
        } else if (selector == IToken.settle.selector) {
            Payment[] memory payments = abi.decode(args, (Payment[]));
            expected.changes = _settles(effects, caller, payments);
            expected.effects = payments.length;
        } else {
            expected.output = _view(selector, args);
        }
    }

    /// Views cannot lie either: the answer has to match the storage.
    function _view(bytes4 selector, bytes calldata args)
        private
        view
        returns (bytes memory)
    {
        if (selector == IToken.name.selector) {
            return abi.encode("Intent Token");
        }
        if (selector == IToken.symbol.selector) return abi.encode("INTENT");
        if (selector == IToken.decimals.selector) return abi.encode(18);

        bytes32 slot;
        if (selector == IToken.totalSupply.selector) {
            slot = SUPPLY;
        } else if (selector == IToken.balanceOf.selector) {
            slot = _at(abi.decode(args, (address)), BALANCES);
        } else if (selector == IToken.allowance.selector) {
            (address owner, address spender) =
                abi.decode(args, (address, address));
            slot = _allowance(owner, spender);
        } else {
            revert("unknown function");
        }
        (, uint256 value) = _read(slot);
        return abi.encode(value);
    }

    /// `amount` moves from one balance to another, announced by one log.
    function _moves(
        Effect[] calldata effects,
        uint256 index,
        address from,
        address to,
        uint256 amount
    ) private view returns (uint256 changes) {
        _logs(effects, index, IToken.Transfer.selector, from, to, amount);
        if (from == to) {
            (uint256 balance,) = _read(_at(from, BALANCES));
            require(balance >= amount, "not enough");
            return _adds(_at(from, BALANCES), 0);
        }
        changes = _takes(_at(from, BALANCES), amount);
        changes += _adds(_at(to, BALANCES), amount);
    }

    /// The allowance shrinks by `amount`, unless it is unlimited.
    function _spends(address owner, address spender, uint256 amount)
        private
        view
        returns (uint256)
    {
        bytes32 slot = _allowance(owner, spender);
        (uint256 allowed,) = _read(slot);
        return _takes(slot, allowed == type(uint256).max ? 0 : amount);
    }

    /// The call states its outcome, and the logic finds a way to reach it.
    /// Ascending order keeps every receiver, and so every slot, distinct.
    function _settles(
        Effect[] calldata effects,
        address payer,
        Payment[] memory payments
    ) private view returns (uint256 changes) {
        uint256 total;
        address last;
        for (uint256 i; i < payments.length; i++) {
            address to = payments[i].to;
            uint256 amount = payments[i].amount;
            require(to > last && to != payer, "order");
            last = to;
            total += amount;
            _logs(effects, i, IToken.Transfer.selector, payer, to, amount);
            changes += _adds(_at(to, BALANCES), amount);
        }
        changes += _takes(_at(payer, BALANCES), total);
    }

    /// Only a log has topics, so there is no need to ask what kind of effect
    /// this is.
    function _logs(
        Effect[] calldata effects,
        uint256 index,
        bytes32 topic,
        address first,
        address second,
        uint256 amount
    ) private pure {
        require(index < effects.length, "missing log");
        Effect calldata log = effects[index];
        require(
            log.topics.length == 3 && log.topics[0] == topic
                && log.topics[1] == bytes32(uint256(uint160(first)))
                && log.topics[2] == bytes32(uint256(uint160(second)))
                && keccak256(log.data) == keccak256(abi.encode(amount)),
            "log"
        );
    }

    function _allowance(address owner, address spender)
        private
        pure
        returns (bytes32)
    {
        return _at(spender, _at(owner, ALLOWANCES));
    }
}
