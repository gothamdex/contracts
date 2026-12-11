// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Script} from "forge-std/Script.sol";
import {MockPyth} from "pyth-sdk-solidity/MockPyth.sol";
import {MockERC20} from "../src/mocks/MockERC20.sol";
import {MockUSDT} from "../src/mocks/MockUSDT.sol";
import {MockFeeToken} from "../src/mocks/MockFeeToken.sol";
import {Faucet} from "../src/mocks/Faucet.sol";
import {MintGate} from "../src/mocks/MintGate.sol";

/// @title DeployMocks
/// @notice Deploys the test tokens, the test price oracle and the faucet of
///         the tokens, and writes their addresses to `deployments/<network>.json`, the file the
///         other repositories read.
/// @dev Run through the Makefile: `make deploy-anvil` or
///      `make deploy-sepolia`.
contract DeployMocks is Script {
    struct Mocks {
        address usdc;
        address usdt;
        address feeToken;
        address pyth;
        address faucet;
    }

    /// @dev What the faucet gives a wallet per day: 10,000 of each stable
    ///      token, 1,000 of the token that takes a fee. All have 6 decimals.
    uint256 internal constant FAUCET_STABLE = 10_000e6;
    uint256 internal constant FAUCET_FEE_TOKEN = 1_000e6;

    /// @dev A price of the test oracle is accepted for this long.
    uint256 internal constant PYTH_VALID_SECONDS = 60;
    /// @dev What the test oracle charges for one price update.
    uint256 internal constant PYTH_UPDATE_FEE_WEI = 1;

    error NotForMainnet();

    function run() external returns (Mocks memory mocks) {
        vm.startBroadcast();
        mocks = deploy();
        vm.stopBroadcast();
        write(mocks, path());
    }

    /// @notice Deploys the five contracts. Refuses to run on Ethereum mainnet.
    /// @dev The faucet comes last, so the addresses of the others on a
    ///      fresh chain stay what they were. On a local chain anyone still
    ///      mints; elsewhere only the faucet does.
    function deploy() public returns (Mocks memory mocks) {
        if (block.chainid == 1) revert NotForMainnet();
        mocks.usdc = address(new MockERC20("USD Coin (GothamDEX test)", "USDC", 6));
        mocks.usdt = address(new MockUSDT());
        mocks.feeToken = address(new MockFeeToken());
        mocks.pyth = address(new MockPyth(PYTH_VALID_SECONDS, PYTH_UPDATE_FEE_WEI));

        address[] memory tokens = new address[](3);
        uint256[] memory amounts = new uint256[](3);
        (tokens[0], amounts[0]) = (mocks.usdc, FAUCET_STABLE);
        (tokens[1], amounts[1]) = (mocks.usdt, FAUCET_STABLE);
        (tokens[2], amounts[2]) = (mocks.feeToken, FAUCET_FEE_TOKEN);
        mocks.faucet = address(new Faucet(msg.sender, tokens, amounts));
        if (block.chainid != 31337) {
            for (uint256 i = 0; i < tokens.length; ++i) {
                MintGate(tokens[i]).setMinter(mocks.faucet);
            }
        }
    }

    /// @notice `deployments/<network>.json` for the chain the script runs on.
    function path() public view returns (string memory) {
        return string.concat("deployments/", network(block.chainid), ".json");
    }

    /// @notice The name of a chain in the file names, or its number.
    function network(uint256 chainId) public pure returns (string memory) {
        if (chainId == 31337) return "anvil";
        if (chainId == 11155111) return "sepolia";
        if (chainId == 560048) return "hoodi";
        return vm.toString(chainId);
    }

    /// @notice Writes the addresses under the key `mocks` of the file. What
    ///         other scripts wrote under other keys of the file is kept.
    function write(Mocks memory mocks, string memory file) public {
        string memory inner = "mocks";
        vm.serializeAddress(inner, "usdc", mocks.usdc);
        vm.serializeAddress(inner, "usdt", mocks.usdt);
        vm.serializeAddress(inner, "feeToken", mocks.feeToken);
        vm.serializeAddress(inner, "pyth", mocks.pyth);
        string memory mocksJson = vm.serializeAddress(inner, "faucet", mocks.faucet);
        if (vm.exists(file)) {
            vm.writeJson(vm.toString(block.chainid), file, ".chainId");
            vm.writeJson(mocksJson, file, ".mocks");
        } else {
            string memory outer = "deployment";
            vm.serializeUint(outer, "chainId", block.chainid);
            vm.writeJson(vm.serializeString(outer, "mocks", mocksJson), file);
        }
    }
}
