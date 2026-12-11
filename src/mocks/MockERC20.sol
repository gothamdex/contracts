// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ERC20} from "solady/tokens/ERC20.sol";
import {MintGate} from "./MintGate.sol";

/// @title MockERC20
/// @notice A test token that anyone can mint, unless its deployer named one
///         minter (`MintGate`). For testnets and tests only: it has no
///         value and is never deployed to mainnet.
/// @dev Deployed as the test USDC (6 decimals). It follows the ERC-20
///      standard to the letter, like the real USDC.
contract MockERC20 is ERC20, MintGate {
    string internal _name;
    string internal _symbol;
    uint8 internal immutable _DECIMALS;

    constructor(string memory name_, string memory symbol_, uint8 decimals_) {
        _name = name_;
        _symbol = symbol_;
        _DECIMALS = decimals_;
    }

    function name() public view override returns (string memory) {
        return _name;
    }

    function symbol() public view override returns (string memory) {
        return _symbol;
    }

    function decimals() public view override returns (uint8) {
        return _DECIMALS;
    }

    /// @notice Mints `amount` to `to`. Open to everyone while no minter is
    ///         named.
    function mint(address to, uint256 amount) external {
        _checkMinter();
        _mint(to, amount);
    }

    /// @dev Solady gives Permit2 an unlimited allowance by default. The real
    ///      tokens do not, so the test tokens do not either.
    function _givePermit2InfiniteAllowance() internal pure override returns (bool) {
        return false;
    }
}
