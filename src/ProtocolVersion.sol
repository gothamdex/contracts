// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title ProtocolVersion
/// @notice Version of the settlement protocol. Nodes compare it with their own
///         version at startup and every epoch, and stop acting on a mismatch.
library ProtocolVersion {
    uint32 internal constant VERSION = 0;
}
