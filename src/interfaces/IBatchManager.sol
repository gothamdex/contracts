// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @notice What the Vault and the forced queue use of the BatchManager.
interface IBatchManager {
    /// @notice The withdrawals root of a batch. Reverts unless the batch is
    /// finalized.
    function finalizedWithdrawalsRoot(uint64 batchId) external view returns (bytes32);

    /// @notice Forced requests applied by the last batch that is submitted
    /// and not cancelled.
    function forcedCount() external view returns (uint64);

    /// @notice Stops the exchange for good. Only the forced queue may call.
    function freeze() external;

    /// @notice Whether the exchange was stopped for good.
    function frozen() external view returns (bool);

    /// @notice Last batch that is submitted and not cancelled.
    function tip() external view returns (uint64);

    /// @notice Last batch that is final.
    function finalizedTip() external view returns (uint64);

    /// @notice The header hash of a batch. Reverts unless the batch is
    /// finalized.
    function finalizedHeaderHash(uint64 batchId) external view returns (bytes32);
}
