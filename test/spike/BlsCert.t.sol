// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {BLS} from "solady/utils/ext/ithaca/BLS.sol";

/// @notice Spike for M0-NODE-01: verifies a committee certificate made with
/// `blst` (validator-node/spikes/bls-cert) through the EIP-2537 precompiles.
/// Not production code: no proof of possession, no registry, no quorum rule.
contract BlsCertVerifier {
    BLS.G1Point[] internal _pubkeys;
    BLS.G1Point internal _negG1Generator;

    constructor(BLS.G1Point[] memory pubkeys, BLS.G1Point memory negG1Generator) {
        for (uint256 i = 0; i < pubkeys.length; ++i) {
            _pubkeys.push(pubkeys[i]);
        }
        _negG1Generator = negG1Generator;
    }

    /// @dev e(aggregated key, H(message)) * e(-G1, signature) == 1
    function verify(bytes32 message, uint256 bitmap, BLS.G2Point calldata signature)
        external
        view
        returns (bool)
    {
        BLS.G1Point memory aggregated;
        bool first = true;
        uint256 n = _pubkeys.length;
        for (uint256 i = 0; i < n; ++i) {
            if (bitmap & (1 << i) == 0) continue;
            if (first) {
                aggregated = _pubkeys[i];
                first = false;
            } else {
                aggregated = BLS.add(aggregated, _pubkeys[i]);
            }
        }
        if (first) return false;

        BLS.G1Point[] memory g1 = new BLS.G1Point[](2);
        BLS.G2Point[] memory g2 = new BLS.G2Point[](2);
        g1[0] = aggregated;
        g2[0] = BLS.hashToG2(abi.encodePacked(message));
        g1[1] = _negG1Generator;
        g2[1] = signature;
        return BLS.pairing(g1, g2);
    }
}

contract BlsCertSpikeTest is Test {
    BlsCertVerifier internal verifier;
    bytes32 internal message;
    uint256 internal bitmap;
    BLS.G2Point internal signature;

    function setUp() public {
        string memory json = vm.readFile("test/vectors/bls_cert.json");
        bytes[] memory rawKeys = vm.parseJsonBytesArray(json, ".pubkeys");
        BLS.G1Point[] memory keys = new BLS.G1Point[](rawKeys.length);
        for (uint256 i = 0; i < rawKeys.length; ++i) {
            keys[i] = abi.decode(rawKeys[i], (BLS.G1Point));
        }
        BLS.G1Point memory negG1 =
            abi.decode(vm.parseJsonBytes(json, ".negG1Generator"), (BLS.G1Point));
        verifier = new BlsCertVerifier(keys, negG1);

        message = vm.parseJsonBytes32(json, ".message");
        bitmap = vm.parseJsonUint(json, ".bitmap");
        signature = abi.decode(vm.parseJsonBytes(json, ".signature"), (BLS.G2Point));
    }

    function test_AcceptsCertificateFromBlst() public view {
        assertTrue(verifier.verify(message, bitmap, signature));
    }

    function test_RejectsAnotherMessage() public view {
        assertFalse(verifier.verify(keccak256("other"), bitmap, signature));
    }

    function test_RejectsAnotherSignerSet() public view {
        // Validators 0, 1 and 2 instead of 0, 1 and 3.
        assertFalse(verifier.verify(message, 7, signature));
        // All four.
        assertFalse(verifier.verify(message, 15, signature));
    }

    function test_RejectsEmptySignerSet() public view {
        assertFalse(verifier.verify(message, 0, signature));
    }
}
