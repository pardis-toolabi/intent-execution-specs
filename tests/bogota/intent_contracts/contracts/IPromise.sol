// SPDX-License-Identifier: CC0-1.0
pragma solidity 0.8.28;

/// What the protocol tells a promise about the call it judges.
struct Context {
    address self;
    address admin;
    address caller;
    uint256 value;
    uint256 oldBalance;
    uint256 newBalance;
    uint256 time;
    uint256 number;
    uint8 mode;
    bool isStatic;
    bytes data;
}

/// A storage slot that changed. Sorted by slot, without duplicates.
struct Diff {
    bytes32 slot;
    bytes32 oldValue;
    bytes32 newValue;
}

/// A call or log the logic made, in order.
struct Effect {
    uint8 kind;
    address to;
    uint256 value;
    bool success;
    bytes data;
    bytes output;
    bytes32[] topics;
}

uint8 constant MODE_CALL = 0;
uint8 constant MODE_BIRTH = 1;
uint8 constant MODE_UPGRADE = 2;

uint8 constant EFFECT_CALL = 1;
uint8 constant EFFECT_STATICCALL = 2;
uint8 constant EFFECT_LOG = 3;

interface IPromise {
    /// Accept by returning this function's selector. Anything else refuses.
    function check(
        Context calldata context,
        Diff[] calldata diffs,
        Effect[] calldata effects,
        bytes calldata output
    ) external view returns (bytes4);
}
