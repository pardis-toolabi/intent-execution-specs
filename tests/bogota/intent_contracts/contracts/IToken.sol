// SPDX-License-Identifier: CC0-1.0
pragma solidity 0.8.28;

/// One line of the outcome of `settle`.
struct Payment {
    address to;
    uint256 amount;
}

interface IToken {
    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(
        address indexed owner, address indexed spender, uint256 value
    );

    function name() external view returns (string memory);
    function symbol() external view returns (string memory);
    function decimals() external view returns (uint8);
    function totalSupply() external view returns (uint256);
    function balanceOf(address) external view returns (uint256);
    function allowance(address, address) external view returns (uint256);
    function transfer(address, uint256) external returns (bool);
    function transferFrom(address, address, uint256) external returns (bool);
    function approve(address, uint256) external returns (bool);

    /// Pay several people at once, in ascending order of address.
    function settle(Payment[] calldata) external;
}
