// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {BLS} from "solady/utils/ext/ithaca/BLS.sol";

/// @notice Committee certificates: an aggregated BLS12-381 signature (public
/// keys in G1, signatures in G2) and the bitmap of who signed, checked with
/// the EIP-2537 precompiles.
///
/// Every message signed under this scheme is a 32-byte digest that starts
/// from its own tag (`BatchHeaderLib.signingDigest`, the proof of possession
/// of `ValidatorRegistry`), so a signature for one purpose is never valid for
/// another.
library BlsCertLib {
    /// @notice Whether signer `i` is in the bitmap: bit `i mod 8`, counted
    /// from the lowest, of byte `i / 8`.
    function isSet(bytes calldata bitmap, uint256 i) internal pure returns (bool) {
        return uint8(bitmap[i >> 3]) & (1 << (i & 7)) != 0;
    }

    /// @notice A bitmap for `n` signers has exactly the bytes it needs and no
    /// bit beyond the last signer, so one set of signers has one encoding.
    function isCanonical(bytes calldata bitmap, uint256 n) internal pure returns (bool) {
        if (bitmap.length != (n + 7) >> 3) return false;
        uint256 spare = (bitmap.length << 3) - n;
        if (spare == 0) return true;
        return uint8(bitmap[bitmap.length - 1]) >> (8 - spare) == 0;
    }

    /// @notice Checks that the keys named by `bitmap` signed `digest`.
    /// @return ok Whether the signature is valid for those keys.
    /// @return signers How many keys the bitmap names.
    /// @dev e(sum of keys, H(digest)) * e(-G1, signature) == 1. The keys must
    /// have passed a proof of possession, or a signer could cancel out the
    /// others' keys.
    function verify(
        bytes32 digest,
        BLS.G1Point[] memory keys,
        bytes calldata bitmap,
        BLS.G2Point calldata signature,
        BLS.G1Point memory negG1
    ) internal view returns (bool ok, uint256 signers) {
        uint256 n = keys.length;
        if (!isCanonical(bitmap, n)) return (false, 0);
        BLS.G1Point memory aggregated;
        for (uint256 i = 0; i < n; ++i) {
            if (!isSet(bitmap, i)) continue;
            aggregated = signers == 0 ? keys[i] : BLS.add(aggregated, keys[i]);
            ++signers;
        }
        if (signers == 0) return (false, 0);

        BLS.G1Point[] memory g1 = new BLS.G1Point[](2);
        BLS.G2Point[] memory g2 = new BLS.G2Point[](2);
        g1[0] = aggregated;
        g2[0] = BLS.hashToG2(abi.encodePacked(digest));
        g1[1] = negG1;
        g2[1] = signature;
        ok = BLS.pairing(g1, g2);
    }

    /// @notice More than two thirds of `n`.
    function isQuorum(uint256 signers, uint256 n) internal pure returns (bool) {
        return n != 0 && signers * 3 > n * 2;
    }
}
