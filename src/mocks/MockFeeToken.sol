// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ERC20} from "solady/tokens/ERC20.sol";
import {MintGate} from "./MintGate.sol";

/// @title MockFeeToken
/// @notice A test token that takes a fee on every transfer: the receiver
///         gets less than was sent. Anyone can mint, unless its deployer named
///         one minter (`MintGate`). For testnets and tests only: never
///         deployed to mainnet.
/// @dev Exists to test that the Vault credits what it received, not what
///      was sent. The fee is burned.
contract MockFeeToken is ERC20, MintGate {
    /// @notice Fee in basis points of the amount sent: 1%.
    uint256 public constant FEE_BPS = 100;

    function name() public pure override returns (string memory) {
        return "Fee On Transfer (GothamDEX test)";
    }

    function symbol() public pure override returns (string memory) {
        return "FEE";
    }

    function decimals() public pure override returns (uint8) {
        return 6;
    }

    /// @notice Mints `amount` to `to`, without a fee. Open to everyone
    ///         while no minter is named.
    function mint(address to, uint256 amount) external {
        _checkMinter();
        _mint(to, amount);
    }

    /// @notice The fee taken when `amount` is sent, rounded up.
    function feeOf(uint256 amount) public pure returns (uint256) {
        return (amount * FEE_BPS + 9999) / 10_000;
    }

    function transfer(address to, uint256 amount) public override returns (bool) {
        uint256 fee = feeOf(amount);
        _burn(msg.sender, fee);
        return super.transfer(to, amount - fee);
    }

    function transferFrom(address from, address to, uint256 amount) public override returns (bool) {
        uint256 fee = feeOf(amount);
        _spendAllowance(from, msg.sender, fee);
        _burn(from, fee);
        return super.transferFrom(from, to, amount - fee);
    }

    function _givePermit2InfiniteAllowance() internal pure override returns (bool) {
        return false;
    }
}
