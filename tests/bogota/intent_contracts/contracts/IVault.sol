// SPDX-License-Identifier: CC0-1.0
pragma solidity 0.8.28;

interface IVault {
    function etherOf(address) external view returns (uint256);
    function tokensOf(address) external view returns (uint256);
    function deposit() external payable;
    function withdraw(uint256 amount) external;
    function withdrawToken(uint256 amount) external;

    /// Spend at most `maxEther` of the caller's ether on at least
    /// `minTokens`. How is up to the logic.
    function buy(uint256 maxEther, uint256 minTokens) external;
}
