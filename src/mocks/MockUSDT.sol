// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {MintGate} from "./MintGate.sol";

/// @title MockUSDT
/// @notice A test token that behaves like the real USDT on Ethereum where
///         the real USDT departs from the ERC-20 standard. Anyone can mint,
///         unless its deployer named one minter (`MintGate`). For testnets
///         and tests only: never deployed to mainnet.
/// @dev The two departures a contract that holds USDT must cope with:
///      - `transfer`, `transferFrom` and `approve` return nothing;
///      - `approve` reverts when changing a non-zero allowance to another
///        non-zero value.
///      It is written out in full, not built on a library, because the
///      libraries return a `bool` from these functions.
contract MockUSDT is MintGate {
    string public constant name = "Tether USD (GothamDEX test)";
    string public constant symbol = "USDT";
    uint8 public constant decimals = 6;

    uint256 public totalSupply;
    mapping(address account => uint256) public balanceOf;
    mapping(address owner => mapping(address spender => uint256)) public allowance;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    error InsufficientBalance();
    error InsufficientAllowance();
    error AllowanceNotZero();

    /// @notice Mints `amount` to `to`. Open to everyone while no minter is
    ///         named.
    function mint(address to, uint256 amount) external {
        _checkMinter();
        totalSupply += amount;
        balanceOf[to] += amount;
        emit Transfer(address(0), to, amount);
    }

    function transfer(address to, uint256 amount) external {
        _transfer(msg.sender, to, amount);
    }

    function transferFrom(address from, address to, uint256 amount) external {
        uint256 allowed = allowance[from][msg.sender];
        if (allowed != type(uint256).max) {
            if (allowed < amount) revert InsufficientAllowance();
            allowance[from][msg.sender] = allowed - amount;
        }
        _transfer(from, to, amount);
    }

    function approve(address spender, uint256 amount) external {
        if (amount != 0 && allowance[msg.sender][spender] != 0) revert AllowanceNotZero();
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
    }

    function _transfer(address from, address to, uint256 amount) internal {
        if (balanceOf[from] < amount) revert InsufficientBalance();
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        emit Transfer(from, to, amount);
    }
}
