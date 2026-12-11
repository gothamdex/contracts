// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @notice What the BatchManager reads from the forced queue.
interface IForcedQueue {
    /// @notice Requests made so far.
    function count() external view returns (uint64);

    /// @notice Hash of the queue after its first `count_` requests.
    function hashAt(uint64 count_) external view returns (bytes32);
}
