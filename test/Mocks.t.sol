// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {SafeTransferLib} from "solady/utils/SafeTransferLib.sol";
import {MockPyth} from "pyth-sdk-solidity/MockPyth.sol";
import {PythStructs} from "pyth-sdk-solidity/PythStructs.sol";
import {MockERC20} from "../src/mocks/MockERC20.sol";
import {MockUSDT} from "../src/mocks/MockUSDT.sol";
import {MockFeeToken} from "../src/mocks/MockFeeToken.sol";
import {DeployMocks} from "../script/DeployMocks.s.sol";

interface IERC20Strict {
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
}

/// @dev A contract that calls a token through the standard interface, which
///      expects a `bool` back.
contract StrictCaller {
    function send(address token, address to, uint256 amount) external returns (bool) {
        return IERC20Strict(token).transfer(to, amount);
    }
}

contract MocksTest is Test {
    address internal constant PERMIT2 = 0x000000000022D473030F116dDEE9F6B43aC78BA3;

    MockERC20 internal usdc;
    MockUSDT internal usdt;
    MockFeeToken internal fee;
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");

    function setUp() public {
        usdc = new MockERC20("USD Coin (GothamDEX test)", "USDC", 6);
        usdt = new MockUSDT();
        fee = new MockFeeToken();
    }

    // ---- test USDC ----

    function test_usdcHasSixDecimalsAndAnyoneCanMint() public {
        assertEq(usdc.decimals(), 6);
        assertEq(usdc.symbol(), "USDC");
        vm.prank(bob);
        usdc.mint(alice, 1_000e6);
        assertEq(usdc.balanceOf(alice), 1_000e6);
        assertEq(usdc.totalSupply(), 1_000e6);
    }

    function test_usdcFollowsTheStandard() public {
        usdc.mint(alice, 100e6);
        vm.prank(alice);
        assertTrue(usdc.transfer(bob, 40e6));
        assertEq(usdc.balanceOf(bob), 40e6);

        vm.prank(alice);
        usdc.approve(bob, 10e6);
        vm.prank(bob);
        assertTrue(usdc.transferFrom(alice, bob, 10e6));
        assertEq(usdc.allowance(alice, bob), 0);
        vm.prank(bob);
        vm.expectRevert();
        usdc.transferFrom(alice, bob, 1);
    }

    function test_permit2HasNoAllowanceUnlessGiven() public {
        usdc.mint(alice, 100e6);
        fee.mint(alice, 100e6);
        assertEq(usdc.allowance(alice, PERMIT2), 0);
        assertEq(fee.allowance(alice, PERMIT2), 0);
        vm.startPrank(PERMIT2);
        vm.expectRevert();
        usdc.transferFrom(alice, bob, 1);
        vm.expectRevert();
        fee.transferFrom(alice, bob, 100);
        vm.stopPrank();
    }

    // ---- test USDT ----

    function test_usdtReturnsNothing() public {
        usdt.mint(address(this), 100e6);
        (bool ok, bytes memory returned) =
            address(usdt).call(abi.encodeWithSignature("transfer(address,uint256)", bob, 1e6));
        assertTrue(ok);
        assertEq(returned.length, 0);
        (ok, returned) =
            address(usdt).call(abi.encodeWithSignature("approve(address,uint256)", bob, 1e6));
        assertTrue(ok);
        assertEq(returned.length, 0);
        assertEq(usdt.balanceOf(bob), 1e6);
    }

    function test_aCallerThatExpectsABoolFailsOnUsdt() public {
        StrictCaller caller = new StrictCaller();
        usdt.mint(address(caller), 5e6);
        usdc.mint(address(caller), 5e6);
        // The same call works for the standard token and reverts for USDT.
        assertTrue(caller.send(address(usdc), bob, 1e6));
        vm.expectRevert();
        caller.send(address(usdt), bob, 1e6);
        assertEq(usdt.balanceOf(bob), 0);
    }

    function test_aSafeTransferLibraryHandlesUsdt() public {
        usdt.mint(address(this), 5e6);
        SafeTransferLib.safeTransfer(address(usdt), bob, 2e6);
        assertEq(usdt.balanceOf(bob), 2e6);

        usdt.mint(alice, 5e6);
        vm.prank(alice);
        usdt.approve(address(this), 3e6);
        SafeTransferLib.safeTransferFrom(address(usdt), alice, bob, 3e6);
        assertEq(usdt.balanceOf(bob), 5e6);
        assertEq(usdt.allowance(alice, address(this)), 0);
    }

    function test_usdtAllowanceMustGoThroughZero() public {
        vm.startPrank(alice);
        usdt.approve(bob, 5e6);
        vm.expectRevert(MockUSDT.AllowanceNotZero.selector);
        usdt.approve(bob, 6e6);
        usdt.approve(bob, 0);
        usdt.approve(bob, 6e6);
        vm.stopPrank();
        assertEq(usdt.allowance(alice, bob), 6e6);
    }

    function test_usdtChecksBalanceAndAllowance() public {
        usdt.mint(alice, 5e6);
        vm.prank(alice);
        vm.expectRevert(MockUSDT.InsufficientBalance.selector);
        usdt.transfer(bob, 5e6 + 1);

        vm.prank(alice);
        usdt.approve(bob, 2e6);
        vm.startPrank(bob);
        vm.expectRevert(MockUSDT.InsufficientAllowance.selector);
        usdt.transferFrom(alice, bob, 2e6 + 1);
        usdt.transferFrom(alice, bob, 2e6);
        vm.stopPrank();
        assertEq(usdt.balanceOf(alice), 3e6);
        assertEq(usdt.balanceOf(bob), 2e6);
        assertEq(usdt.totalSupply(), 5e6);
        assertEq(usdt.decimals(), 6);
    }

    // ---- token with a fee on transfer ----

    function test_theReceiverGetsLessThanWasSent() public {
        fee.mint(alice, 1_000e6);
        vm.prank(alice);
        fee.transfer(bob, 100e6);
        assertEq(fee.balanceOf(alice), 900e6);
        assertEq(fee.balanceOf(bob), 99e6);
        assertEq(fee.totalSupply(), 999e6);
    }

    function test_transferFromTakesTheFeeAndTheWholeAllowance() public {
        fee.mint(alice, 1_000e6);
        vm.prank(alice);
        fee.approve(address(this), 100e6);
        fee.transferFrom(alice, bob, 100e6);
        assertEq(fee.balanceOf(alice), 900e6);
        assertEq(fee.balanceOf(bob), 99e6);
        assertEq(fee.allowance(alice, address(this)), 0);

        // An allowance for less than the amount sent is not enough.
        vm.prank(alice);
        fee.approve(address(this), 99e6);
        vm.expectRevert();
        fee.transferFrom(alice, bob, 100e6);
    }

    function test_theFeeIsRoundedUp() public {
        assertEq(fee.feeOf(0), 0);
        assertEq(fee.feeOf(1), 1);
        assertEq(fee.feeOf(100), 1);
        assertEq(fee.feeOf(101), 2);
        fee.mint(alice, 10);
        vm.prank(alice);
        fee.transfer(bob, 1);
        assertEq(fee.balanceOf(alice), 9);
        assertEq(fee.balanceOf(bob), 0);
    }

    function testFuzz_feeTokenKeepsItsBooks(uint128 minted, uint128 sent) public {
        sent = uint128(bound(sent, 0, minted));
        fee.mint(alice, minted);
        uint256 taken = fee.feeOf(sent);
        vm.prank(alice);
        fee.transfer(bob, sent);
        assertEq(fee.balanceOf(alice), uint256(minted) - sent);
        assertEq(fee.balanceOf(bob), uint256(sent) - taken);
        assertEq(fee.totalSupply(), uint256(minted) - taken);
        if (sent != 0) assertLt(fee.balanceOf(bob), sent);
    }

    // ---- test oracle ----

    function test_thePriceOracleGivesBackWhatWasSet() public {
        MockPyth pyth = new MockPyth(60, 1);
        bytes32 feed = keccak256("ETH/USD test feed");
        vm.warp(1_800_000_000);
        bytes[] memory update = new bytes[](1);
        update[0] = pyth.createPriceFeedUpdateData(
            feed, 3_450_12000000, 1_000000, -8, 3_449_00000000, 2_000000, uint64(block.timestamp)
        );
        uint256 cost = pyth.getUpdateFee(update);
        assertEq(cost, 1);
        pyth.updatePriceFeeds{value: cost}(update);

        PythStructs.Price memory price = pyth.getPriceNoOlderThan(feed, 60);
        assertEq(price.price, 3_450_12000000);
        assertEq(price.expo, -8);
        assertEq(price.publishTime, block.timestamp);

        // A price older than allowed is refused.
        vm.warp(block.timestamp + 61);
        vm.expectRevert();
        pyth.getPriceNoOlderThan(feed, 60);
    }

    // ---- deploy script ----

    function test_theScriptDeploysTheFourContracts() public {
        DeployMocks script = new DeployMocks();
        DeployMocks.Mocks memory mocks = script.deploy();
        assertEq(MockERC20(mocks.usdc).decimals(), 6);
        assertEq(MockERC20(mocks.usdc).symbol(), "USDC");
        assertEq(MockUSDT(mocks.usdt).decimals(), 6);
        assertEq(MockUSDT(mocks.usdt).symbol(), "USDT");
        assertEq(MockFeeToken(mocks.feeToken).FEE_BPS(), 100);
        assertEq(MockPyth(mocks.pyth).getValidTimePeriod(), 60);
    }

    function test_theScriptRefusesMainnet() public {
        DeployMocks script = new DeployMocks();
        vm.chainId(1);
        vm.expectRevert(DeployMocks.NotForMainnet.selector);
        script.deploy();
    }

    function test_theFileIsNamedAfterTheNetwork() public {
        DeployMocks script = new DeployMocks();
        assertEq(script.network(31337), "anvil");
        assertEq(script.network(11155111), "sepolia");
        assertEq(script.network(560048), "hoodi");
        assertEq(script.network(424242), "424242");
        vm.chainId(11155111);
        assertEq(script.path(), "deployments/sepolia.json");
    }

    function test_theScriptWritesTheAddressesAndKeepsOtherKeys() public {
        DeployMocks script = new DeployMocks();
        string memory file = "deployments/test-write.json";
        if (vm.exists(file)) vm.removeFile(file);

        DeployMocks.Mocks memory first = script.deploy();
        script.write(first, file);
        string memory json = vm.readFile(file);
        assertEq(vm.parseJsonUint(json, ".chainId"), block.chainid);
        assertEq(vm.parseJsonAddress(json, ".mocks.usdc"), first.usdc);
        assertEq(vm.parseJsonAddress(json, ".mocks.usdt"), first.usdt);
        assertEq(vm.parseJsonAddress(json, ".mocks.feeToken"), first.feeToken);
        assertEq(vm.parseJsonAddress(json, ".mocks.pyth"), first.pyth);

        // Another script has added its own key; deploying again replaces the
        // addresses of the mocks and leaves that key alone.
        vm.writeJson(
            '{"chainId":31337,"mocks":{},"vault":"0x00000000000000000000000000000000000d0e0f"}',
            file
        );
        vm.writeJson(vm.readFile(file), file);
        DeployMocks.Mocks memory second = script.deploy();
        assertTrue(second.usdc != first.usdc);
        script.write(second, file);
        json = vm.readFile(file);
        assertEq(vm.parseJsonAddress(json, ".mocks.usdc"), second.usdc);
        assertEq(vm.parseJsonAddress(json, ".mocks.pyth"), second.pyth);
        assertEq(vm.parseJsonAddress(json, ".vault"), 0x00000000000000000000000000000000000d0E0F);
        assertEq(vm.parseJsonUint(json, ".chainId"), block.chainid);
        vm.removeFile(file);
    }
}
