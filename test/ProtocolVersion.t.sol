// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ProtocolVersion} from "../src/ProtocolVersion.sol";

contract ProtocolVersionTest is Test {
    function test_initialVersionIsZero() public pure {
        assertEq(ProtocolVersion.VERSION, 0);
    }
}
