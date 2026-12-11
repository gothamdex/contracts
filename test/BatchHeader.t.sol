// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {BatchHeader, BatchHeaderLib, TokenAmount} from "../src/libraries/BatchHeaderLib.sol";

/// @notice Checks the batch header against `test/vectors/batch.json`, a copy
///         of `crates/types/vectors/batch.json` of the validator-node
///         repository. That file is produced with viem and checked by the
///         Rust code, so the three implementations must give the same bytes
///         and hashes.
contract BatchHeaderTest is Test {
    uint256 internal constant HEADERS = 2;

    string internal json;
    uint256 internal chainId;
    address internal inbox;

    function setUp() public {
        json = vm.readFile("test/vectors/batch.json");
        chainId = vm.parseJsonUint(json, ".deployment.chainId");
        inbox = vm.parseJsonAddress(json, ".deployment.inbox");
    }

    function _at(uint256 i, string memory field) internal pure returns (string memory) {
        return string.concat(".headers[", vm.toString(i), "]", field);
    }

    function _u64(uint256 i, string memory field) internal view returns (uint64) {
        return uint64(vm.parseJsonUint(json, _at(i, field)));
    }

    function _load(uint256 i) internal view returns (BatchHeader memory h) {
        h.batchId = _u64(i, ".header.batchId");
        h.epoch = _u64(i, ".header.epoch");
        h.engineVersion = uint32(vm.parseJsonUint(json, _at(i, ".header.engineVersion")));
        h.round = _u64(i, ".header.round");
        h.prevStateRoot = vm.parseJsonBytes32(json, _at(i, ".header.prevStateRoot"));
        h.stateRoot = vm.parseJsonBytes32(json, _at(i, ".header.stateRoot"));
        h.accountsRoot = vm.parseJsonBytes32(json, _at(i, ".header.accountsRoot"));
        h.shardRoots = vm.parseJsonBytes32Array(json, _at(i, ".header.shardRoots"));
        h.dataRoot = vm.parseJsonBytes32(json, _at(i, ".header.dataRoot"));
        h.eventsRoot = vm.parseJsonBytes32(json, _at(i, ".header.eventsRoot"));
        h.withdrawalsRoot = vm.parseJsonBytes32(json, _at(i, ".header.withdrawalsRoot"));
        h.pricesRoot = vm.parseJsonBytes32(json, _at(i, ".header.pricesRoot"));
        h.depositCount = _u64(i, ".header.depositCount");
        h.depositQueueHash = vm.parseJsonBytes32(json, _at(i, ".header.depositQueueHash"));
        h.forcedCount = _u64(i, ".header.forcedCount");
        h.forcedQueueHash = vm.parseJsonBytes32(json, _at(i, ".header.forcedQueueHash"));
        address[] memory tokens = vm.parseJsonAddressArray(json, _at(i, ".liabilityTokens"));
        uint256[] memory amounts = vm.parseJsonUintArray(json, _at(i, ".liabilityAmounts"));
        assertEq(tokens.length, amounts.length);
        h.totalLiabilities = new TokenAmount[](tokens.length);
        for (uint256 k = 0; k < tokens.length; ++k) {
            assertLe(amounts[k], type(uint128).max);
            h.totalLiabilities[k] = TokenAmount(tokens[k], uint128(amounts[k]));
        }
    }

    function test_theVectorFileHasTheHeadersThisTestReads() public view {
        assertTrue(vm.keyExistsJson(json, _at(HEADERS - 1, ".hash")));
        assertFalse(vm.keyExistsJson(json, _at(HEADERS, ".hash")));
        // The second header is the one with lists and the largest numbers.
        BatchHeader memory h = _load(1);
        assertEq(h.shardRoots.length, 3);
        assertEq(h.totalLiabilities.length, 2);
        assertEq(h.totalLiabilities[1].amount, type(uint128).max);
        assertEq(h.batchId, type(uint64).max);
    }

    function test_signingTagIsTheTextOfTheVectors() public view {
        string memory tag = vm.parseJsonString(json, ".headerSigningTag");
        assertEq(BatchHeaderLib.SIGNING_TAG, keccak256(bytes(tag)));
    }

    function test_bytesAndHashMatchTheVectors() public view {
        for (uint256 i = 0; i < HEADERS; ++i) {
            BatchHeader memory h = _load(i);
            bytes memory encoded = vm.parseJsonBytes(json, _at(i, ".encoded"));
            bytes32 expected = vm.parseJsonBytes32(json, _at(i, ".hash"));
            assertEq(abi.encode(h), encoded);
            assertEq(BatchHeaderLib.hash(h), expected);
            // The bytes of the vector decode to a header with the same hash.
            BatchHeader memory decoded = abi.decode(encoded, (BatchHeader));
            assertEq(BatchHeaderLib.hash(decoded), expected);
        }
    }

    function test_signingDigestMatchesTheVectors() public view {
        for (uint256 i = 0; i < HEADERS; ++i) {
            bytes32 headerHash = BatchHeaderLib.hash(_load(i));
            bytes32 expected = vm.parseJsonBytes32(json, _at(i, ".signingDigest"));
            assertEq(BatchHeaderLib.signingDigest(headerHash, chainId, inbox), expected);
            // Another chain or another contract gives another digest.
            assertNotEq(BatchHeaderLib.signingDigest(headerHash, chainId + 1, inbox), expected);
            assertNotEq(BatchHeaderLib.signingDigest(headerHash, chainId, address(this)), expected);
            assertNotEq(expected, headerHash);
        }
    }

    function test_stateRootMatchesTheVectors() public view {
        for (uint256 i = 0; i < HEADERS; ++i) {
            BatchHeader memory h = _load(i);
            assertEq(BatchHeaderLib.stateRoot(h.accountsRoot, h.shardRoots), h.stateRoot);
            assertTrue(BatchHeaderLib.isWellFormed(h));
        }
    }

    function test_aHeaderHasOneForm() public view {
        BatchHeader memory h = _load(1);

        h.accountsRoot = bytes32(0);
        assertFalse(BatchHeaderLib.isWellFormed(h));

        h = _load(1);
        (h.shardRoots[0], h.shardRoots[1]) = (h.shardRoots[1], h.shardRoots[0]);
        assertFalse(BatchHeaderLib.isWellFormed(h));

        h = _load(1);
        h.shardRoots = new bytes32[](0);
        h.stateRoot = BatchHeaderLib.stateRoot(h.accountsRoot, h.shardRoots);
        assertFalse(BatchHeaderLib.isWellFormed(h));

        h = _load(1);
        (h.totalLiabilities[0], h.totalLiabilities[1]) =
        (h.totalLiabilities[1], h.totalLiabilities[0]);
        assertFalse(BatchHeaderLib.isWellFormed(h));

        h = _load(1);
        h.totalLiabilities[1].token = h.totalLiabilities[0].token;
        assertFalse(BatchHeaderLib.isWellFormed(h));

        h = _load(1);
        h.totalLiabilities[0].amount = 0;
        assertFalse(BatchHeaderLib.isWellFormed(h));
    }

    function testFuzz_everyFieldChangesTheHash(uint8 field, bytes32 other) public view {
        BatchHeader memory h = _load(1);
        bytes32 before = BatchHeaderLib.hash(h);
        field = uint8(bound(field, 0, 16));
        if (field == 0) h.batchId ^= uint64(uint256(other) | 1);
        if (field == 1) h.epoch ^= uint64(uint256(other) | 1);
        if (field == 2) h.engineVersion ^= uint32(uint256(other) | 1);
        if (field == 3) h.round ^= uint64(uint256(other) | 1);
        if (field == 4) h.prevStateRoot ^= other | bytes32(uint256(1));
        if (field == 5) h.stateRoot ^= other | bytes32(uint256(1));
        if (field == 6) h.accountsRoot ^= other | bytes32(uint256(1));
        if (field == 7) h.shardRoots[uint256(other) % 3] ^= other | bytes32(uint256(1));
        if (field == 8) h.dataRoot ^= other | bytes32(uint256(1));
        if (field == 9) h.eventsRoot ^= other | bytes32(uint256(1));
        if (field == 10) h.withdrawalsRoot ^= other | bytes32(uint256(1));
        if (field == 11) h.pricesRoot ^= other | bytes32(uint256(1));
        if (field == 12) h.depositCount ^= uint64(uint256(other) | 1);
        if (field == 13) h.depositQueueHash ^= other | bytes32(uint256(1));
        if (field == 14) h.forcedCount ^= uint64(uint256(other) | 1);
        if (field == 15) h.forcedQueueHash ^= other | bytes32(uint256(1));
        if (field == 16) {
            h.totalLiabilities[uint256(other) % 2].amount ^= uint128(uint256(other) | 1);
        }
        assertNotEq(BatchHeaderLib.hash(h), before);
    }
}
