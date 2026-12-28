// SPDX-License-Identifier: CC0-1.0
pragma solidity 0.8.28;

import "./IPromise.sol";

/// The part every promise here shares.
///
/// A promise states the exact outcome it expects: which slots change and to
/// what, how many effects there are, and what is returned. The base contract
/// then refuses everything that was not expected. A rule that is forgotten
/// makes the promise refuse too much, never too little.
abstract contract Promise is IPromise {
    address constant STATE_READ = address(0x4901);

    struct Expected {
        uint256 changes;
        uint256 effects;
        bytes output;
    }

    function check(
        Context calldata context,
        Diff[] calldata diffs,
        Effect[] calldata effects,
        bytes calldata output
    ) external view returns (bytes4) {
        Expected memory expected;
        if (context.mode == MODE_BIRTH) {
            expected = _birth(context, effects);
        } else if (context.mode == MODE_CALL) {
            expected = _call(context, effects);
        } else {
            // New logic is welcome, as long as installing it does nothing.
            require(context.mode == MODE_UPGRADE, "mode");
        }
        require(diffs.length == expected.changes, "other storage changed");
        require(effects.length == expected.effects, "other effects");
        require(
            keccak256(output) == keccak256(expected.output), "return value"
        );
        return IPromise.check.selector;
    }

    function _birth(Context calldata context, Effect[] calldata effects)
        internal
        view
        virtual
        returns (Expected memory);

    function _call(Context calldata context, Effect[] calldata effects)
        internal
        view
        virtual
        returns (Expected memory);

    /// The value of a slot of the contract, before and after the call.
    function _read(bytes32 slot)
        internal
        view
        returns (uint256 before, uint256 afterwards)
    {
        (bool ok, bytes memory values) =
            STATE_READ.staticcall(abi.encode(slot));
        require(ok, "state read");
        return abi.decode(values, (uint256, uint256));
    }

    /// The three functions below pin a slot to one exact new value. They
    /// return how many slots that changes, so that callers can add up the
    /// changes they expect.
    function _sets(bytes32 slot, uint256 value)
        internal
        view
        returns (uint256)
    {
        (uint256 before, uint256 afterwards) = _read(slot);
        require(afterwards == value, "slot");
        return before == value ? 0 : 1;
    }

    function _adds(bytes32 slot, uint256 amount)
        internal
        view
        returns (uint256)
    {
        (uint256 before, uint256 afterwards) = _read(slot);
        require(afterwards == before + amount, "slot");
        return amount == 0 ? 0 : 1;
    }

    function _takes(bytes32 slot, uint256 amount)
        internal
        view
        returns (uint256)
    {
        (uint256 before, uint256 afterwards) = _read(slot);
        require(before >= amount, "not enough");
        require(afterwards == before - amount, "slot");
        return amount == 0 ? 0 : 1;
    }

    /// The slot of `mapping(address => ...)` at `base`, as Solidity lays it
    /// out.
    function _at(address key, bytes32 base) internal pure returns (bytes32) {
        return keccak256(abi.encode(key, base));
    }

    function _selector(bytes calldata data) internal pure returns (bytes4) {
        return bytes4(data[:4]);
    }
}
