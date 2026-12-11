// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";

/// Spike for M0-ENG-03. Measures what it costs a contract to check that one
/// account is in the state root, for the two tree libraries whose proofs are a
/// plain path of sibling hashes. The proofs come from the Rust libraries, run on
/// one million accounts by `validator-node/spikes/state-tree`.
///
/// These verifiers exist to be measured. They are not the vault's verifier.

/// Path proof of `jmt` with keccak: nodes are hashed under a domain prefix.
contract JmtProofVerifier {
    function verify(bytes32 root, bytes32 key, bytes32 valueHash, bytes32[] calldata siblings)
        external
        pure
        returns (bool)
    {
        bytes32 node = keccak256(abi.encodePacked("JMT::LeafNode", key, valueHash));
        uint256 depth = siblings.length;
        for (uint256 i = 0; i < depth; ++i) {
            // siblings[0] is the lowest. Counting key bits from the most
            // significant, bit `depth - 1 - i` says which side this node is on.
            bool isRight = (uint256(key) >> (256 - depth + i)) & 1 == 1;
            node = isRight
                ? keccak256(abi.encodePacked("JMT::IntrnalNode", siblings[i], node))
                : keccak256(abi.encodePacked("JMT::IntrnalNode", node, siblings[i]));
        }
        return node == root;
    }
}

/// Path proof of `nomt` with keccak: the top bit of a node hash says whether it
/// is a leaf (1) or an internal node (0).
contract NomtProofVerifier {
    uint256 private constant TOP_BIT = 1 << 255;

    function verify(bytes32 root, bytes32 key, bytes32 valueHash, bytes32[] calldata siblings)
        external
        pure
        returns (bool)
    {
        uint256 node = uint256(keccak256(abi.encodePacked(key, valueHash))) | TOP_BIT;
        uint256 depth = siblings.length;
        for (uint256 i = 0; i < depth; ++i) {
            bool isRight = (uint256(key) >> (256 - depth + i)) & 1 == 1;
            bytes32 parent = isRight
                ? keccak256(abi.encodePacked(siblings[i], node))
                : keccak256(abi.encodePacked(node, siblings[i]));
            node = uint256(parent) & ~TOP_BIT;
        }
        return bytes32(node) == root;
    }
}

interface IProofVerifier {
    function verify(bytes32 root, bytes32 key, bytes32 valueHash, bytes32[] calldata siblings)
        external
        pure
        returns (bool);
}

abstract contract StateProofTest is Test {
    uint256 internal constant PROOFS = 3;

    IProofVerifier internal verifier;
    bytes32 internal root;
    bytes32[PROOFS] internal keys;
    bytes32[PROOFS] internal valueHashes;
    bytes32[][PROOFS] internal siblings;

    function load(string memory path) internal {
        string memory json = vm.readFile(path);
        assertEq(vm.parseJsonUint(json, ".accounts"), 1_000_000);
        root = vm.parseJsonBytes32(json, ".root");
        for (uint256 i = 0; i < PROOFS; ++i) {
            string memory at = string.concat(".proofs[", vm.toString(i), "]");
            keys[i] = vm.parseJsonBytes32(json, string.concat(at, ".key"));
            valueHashes[i] = keccak256(vm.parseJsonBytes(json, string.concat(at, ".value")));
            siblings[i] = vm.parseJsonBytes32Array(json, string.concat(at, ".siblings"));
        }
    }

    function test_AcceptsProofsFromTheLibrary() public view {
        for (uint256 i = 0; i < PROOFS; ++i) {
            assertTrue(verifier.verify(root, keys[i], valueHashes[i], siblings[i]));
        }
    }

    function test_RejectsAnotherValue() public view {
        assertFalse(verifier.verify(root, keys[0], valueHashes[1], siblings[0]));
    }

    function test_RejectsAnotherAccount() public view {
        assertFalse(verifier.verify(root, keys[1], valueHashes[0], siblings[0]));
    }

    function test_RejectsAnotherRoot() public view {
        assertFalse(verifier.verify(keccak256("root"), keys[0], valueHashes[0], siblings[0]));
    }

    function test_RejectsAChangedSibling() public view {
        bytes32[] memory changed = siblings[0];
        changed[changed.length / 2] ^= bytes32(uint256(1));
        assertFalse(verifier.verify(root, keys[0], valueHashes[0], changed));
    }

    function test_RejectsAShortenedPath() public view {
        bytes32[] memory full = siblings[0];
        bytes32[] memory shortened = new bytes32[](full.length - 1);
        for (uint256 i = 0; i < shortened.length; ++i) {
            shortened[i] = full[i];
        }
        assertFalse(verifier.verify(root, keys[0], valueHashes[0], shortened));
    }
}

contract JmtStateProofTest is StateProofTest {
    function setUp() public {
        verifier = IProofVerifier(address(new JmtProofVerifier()));
        load("test/vectors/state_proof_jmt.json");
    }
}

contract NomtStateProofTest is StateProofTest {
    function setUp() public {
        verifier = IProofVerifier(address(new NomtProofVerifier()));
        load("test/vectors/state_proof_nomt.json");
    }
}
