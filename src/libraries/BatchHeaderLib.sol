// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @notice An amount of one token, in the smallest unit of the token.
struct TokenAmount {
    address token;
    uint128 amount;
}

/// @notice What the validators sign and post for one batch.
/// @dev The format is specified in `spec/batch.md` of the validator-node
///      repository and must stay identical to `BatchHeader` in its
///      `crates/types/src/header.rs`: same fields, same order, same types.
///      Both sides are tested against `test/vectors/batch.json`.
struct BatchHeader {
    // Batches are numbered without gaps.
    uint64 batchId;
    // Epoch of the validator set that signs the header.
    uint64 epoch;
    // Version of the rules the batch was executed with.
    uint32 engineVersion;
    // Number of the last settlement round the batch contains.
    uint64 round;
    // `stateRoot` of the previous batch.
    bytes32 prevStateRoot;
    // keccak256(abi.encode(accountsRoot, shardRoots))
    bytes32 stateRoot;
    bytes32 accountsRoot;
    // One root for each shard; the position is the shard number.
    bytes32[] shardRoots;
    bytes32 dataRoot;
    bytes32 eventsRoot;
    bytes32 withdrawalsRoot;
    bytes32 pricesRoot;
    // Number of L1 deposits processed up to and including this batch.
    uint64 depositCount;
    // Hash of the L1 deposit queue at `depositCount`.
    bytes32 depositQueueHash;
    // Number of L1 forced requests applied up to and including this batch.
    uint64 forcedCount;
    // Hash of the L1 forced queue at `forcedCount`.
    bytes32 forcedQueueHash;
    // Every token with a non-zero sum once, in ascending order of address.
    TokenAmount[] totalLiabilities;
}

/// @title BatchHeaderLib
/// @notice Hashes of a batch header, and the rules of its form.
library BatchHeaderLib {
    /// @dev Hashed into the digest the validators sign, so that a signature
    ///      on a header cannot stand for anything else.
    bytes32 internal constant SIGNING_TAG = keccak256("GothamDEX BatchHeader v0");

    /// @notice The hash that identifies a header.
    function hash(BatchHeader memory header) internal pure returns (bytes32) {
        return keccak256(abi.encode(header));
    }

    /// @notice What the validators sign for the header with hash `headerHash`.
    /// @dev The chain and the receiving contract are part of the digest: a
    ///      signature made for one deployment is not valid for another.
    function signingDigest(bytes32 headerHash, uint256 chainId, address inbox)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(SIGNING_TAG, chainId, inbox, headerHash));
    }

    /// @notice The state root of a header from its parts.
    /// @dev The number of shards is part of what is hashed, and the hashed
    ///      bytes are never the 64 bytes that a node of a Merkle tree hashes.
    function stateRoot(bytes32 accountsRoot, bytes32[] memory shardRoots)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(accountsRoot, shardRoots));
    }

    /// @notice Whether the header is in its one accepted form: the state
    ///         root fits its parts, there is at least one shard, and the
    ///         liabilities are non-zero and in ascending order of token.
    function isWellFormed(BatchHeader memory header) internal pure returns (bool) {
        if (header.shardRoots.length == 0) return false;
        if (header.stateRoot != stateRoot(header.accountsRoot, header.shardRoots)) return false;
        uint256 n = header.totalLiabilities.length;
        for (uint256 i = 0; i < n; ++i) {
            if (header.totalLiabilities[i].amount == 0) return false;
            if (i != 0 && header.totalLiabilities[i].token <= header.totalLiabilities[i - 1].token)
            {
                return false;
            }
        }
        return true;
    }
}
