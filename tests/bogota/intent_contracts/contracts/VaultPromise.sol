// SPDX-License-Identifier: CC0-1.0
pragma solidity 0.8.28;

import "./IToken.sol";
import "./IVault.sol";
import "./Promise.sol";

/// The promise of a vault that holds ether and one token, and trades between
/// them.
///
/// Storage: slot 0 maps a user to their ether, slot 1 is the sum of it, slot
/// 2 maps a user to their tokens, slot 3 is the sum of those.
///
/// Trading is where a promise earns its keep. Finding a good route takes a
/// lot of code that changes often. Saying what a fair trade is takes a few
/// lines that never change.
contract VaultPromise is Promise {
    bytes32 constant ETHER = 0;
    bytes32 constant ETHER_TOTAL = bytes32(uint256(1));
    bytes32 constant TOKENS = bytes32(uint256(2));
    bytes32 constant TOKENS_TOTAL = bytes32(uint256(3));

    /// The admin's logic may keep one part in this many of the tokens it
    /// buys.
    uint256 constant FEE_DIVISOR = 100;

    address immutable TOKEN;

    constructor(address token) {
        TOKEN = token;
    }

    /// The vault starts out empty.
    function _birth(Context calldata, Effect[] calldata)
        internal
        pure
        override
        returns (Expected memory)
    {}

    function _call(Context calldata context, Effect[] calldata effects)
        internal
        view
        override
        returns (Expected memory expected)
    {
        address caller = context.caller;
        bytes4 selector = _selector(context.data);
        bytes calldata args = context.data[4:];

        require(
            context.value == 0 || selector == IVault.deposit.selector, "ether"
        );
        if (selector == IVault.deposit.selector) {
            expected.changes = _adds(_at(caller, ETHER), context.value);
            expected.changes += _adds(ETHER_TOTAL, context.value);
        } else if (selector == IVault.withdraw.selector) {
            uint256 amount = abi.decode(args, (uint256));
            _calls(effects, caller, amount, "", "");
            expected.changes = _takes(_at(caller, ETHER), amount);
            expected.changes += _takes(ETHER_TOTAL, amount);
            expected.effects = 1;
        } else if (selector == IVault.withdrawToken.selector) {
            uint256 amount = abi.decode(args, (uint256));
            _calls(
                effects,
                TOKEN,
                0,
                abi.encodeCall(IToken.transfer, (caller, amount)),
                abi.encode(true)
            );
            expected.changes = _takes(_at(caller, TOKENS), amount);
            expected.changes += _takes(TOKENS_TOTAL, amount);
            expected.effects = 1;
        } else if (selector == IVault.buy.selector) {
            expected.changes = _buys(context, effects);
            expected.effects = effects.length;
        } else {
            expected.output = _view(selector, args);
        }

        // Ether that is forced in from outside is welcome and belongs to
        // nobody, so the balance may exceed what the vault owes.
        (, uint256 owed) = _read(ETHER_TOTAL);
        require(context.newBalance >= owed, "ether missing");
    }

    function _view(bytes4 selector, bytes calldata args)
        private
        view
        returns (bytes memory)
    {
        bytes32 base;
        if (selector == IVault.etherOf.selector) base = ETHER;
        else if (selector == IVault.tokensOf.selector) base = TOKENS;
        else revert("unknown function");
        (, uint256 value) = _read(_at(abi.decode(args, (address)), base));
        return abi.encode(value);
    }

    /// The logic may call whatever it likes, as long as its first and last
    /// act is to ask the token for the vault's balance, and it never calls
    /// the token in between. What came in is then the difference between two
    /// answers the protocol recorded, and nothing went out.
    function _buys(Context calldata context, Effect[] calldata effects)
        private
        view
        returns (uint256 changes)
    {
        (uint256 maxEther, uint256 minTokens) =
            abi.decode(context.data[4:], (uint256, uint256));
        uint256 last = effects.length - 1;
        uint256 before = _balanceRead(context.self, effects[0]);
        uint256 afterwards = _balanceRead(context.self, effects[last]);
        require(afterwards >= before, "tokens missing");
        uint256 bought = afterwards - before;

        uint256 spent;
        for (uint256 i = 1; i < last; i++) {
            Effect calldata effect = effects[i];
            if (effect.kind == EFFECT_STATICCALL) continue;
            require(effect.kind == EFFECT_CALL, "log");
            require(effect.to != TOKEN, "touched the token");
            if (effect.success) spent += effect.value;
        }
        require(spent <= maxEther, "paid too much");

        uint256 fee = _feeOf(context);
        require(fee <= bought / FEE_DIVISOR, "fee");
        require(bought - fee >= minTokens, "too few tokens");

        changes = _takes(_at(context.caller, ETHER), spent);
        changes += _takes(ETHER_TOTAL, spent);
        changes += _adds(_at(context.caller, TOKENS), bought - fee);
        changes += _adds(TOKENS_TOTAL, bought);
        changes += fee == 0 ? 0 : 1;
    }

    /// The fee is whatever the admin's tokens grew by. An admin who trades
    /// pays the fee to themselves, which is no fee.
    function _feeOf(Context calldata context) private view returns (uint256) {
        if (context.caller == context.admin) return 0;
        (uint256 before, uint256 afterwards) =
            _read(_at(context.admin, TOKENS));
        require(afterwards >= before, "admin pays");
        return afterwards - before;
    }

    /// `effect` asked the token for the vault's balance, and was told this.
    function _balanceRead(address self, Effect calldata effect)
        private
        view
        returns (uint256)
    {
        require(
            effect.kind == EFFECT_STATICCALL && effect.to == TOKEN
                && effect.success
                && keccak256(effect.data)
                    == keccak256(abi.encodeCall(IToken.balanceOf, (self))),
            "balance not read"
        );
        return abi.decode(effect.output, (uint256));
    }

    /// The first effect is this call, and it succeeded. An empty `output`
    /// means that the answer does not matter.
    function _calls(
        Effect[] calldata effects,
        address to,
        uint256 value,
        bytes memory data,
        bytes memory output
    ) private pure {
        require(effects.length > 0, "missing call");
        Effect calldata effect = effects[0];
        require(
            effect.kind == EFFECT_CALL && effect.to == to
                && effect.value == value && effect.success
                && keccak256(effect.data) == keccak256(data)
                && (output.length == 0
                    || keccak256(effect.output) == keccak256(output)),
            "call"
        );
    }
}
