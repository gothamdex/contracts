// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @notice What the BatchManager reads from the Vault: the deposit queue.
interface IVault {
    /// @notice Deposits made so far.
    function depositCount() external view returns (uint64);

    /// @notice Hash of the deposit queue after its first `count` deposits.
    function depositHashAt(uint64 count) external view returns (bytes32);

    /// @notice Block time of the deposit at `index`.
    function depositTime(uint64 index) external view returns (uint64);

    /// @notice Everything ever deposited of a token, and everything paid out.
    function totalDeposited(address token) external view returns (uint256);

    function totalWithdrawn(address token) external view returns (uint256);

    /// @notice Pays `amount` of `token` to `to`. Only the escape hatch may
    /// call, and the Vault never pays out more of a token than came in.
    function payExit(address token, address to, uint256 amount) external;
}
