// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Ownable} from "solady/auth/Ownable.sol";

interface IMintable {
    function mint(address to, uint256 amount) external;
}

/// @title Faucet
/// @notice Gives test tokens on a public testnet: a fixed amount of each
///         token to a wallet, once per day. For testnets only: the tokens
///         have no value and this is never deployed to mainnet.
/// @dev The limit holds only when the tokens name this contract as their
///      one minter (`MintGate.setMinter`). It is a limit per wallet, and a
///      person can make many wallets: it keeps balances on the testnet in
///      a sensible range, it is not a defence against someone determined.
contract Faucet is Ownable {
    /// @notice A wallet waits this long between two claims of one token.
    uint64 public constant PERIOD = 1 days;

    /// @notice What one claim of a token gives; zero for a token that is
    ///         not offered.
    mapping(address token => uint256) public amountOf;
    /// @notice When a wallet last claimed a token; zero if it never did.
    mapping(address token => mapping(address wallet => uint64)) public lastClaim;

    event AmountSet(address indexed token, uint256 amount);
    event Claimed(address indexed token, address indexed wallet, uint256 amount);
    event Granted(address indexed token, address indexed to, uint256 amount);

    error NotOffered();
    error TooSoon(uint64 nextAt);
    error LengthMismatch();

    constructor(address owner_, address[] memory tokens, uint256[] memory amounts) {
        if (tokens.length != amounts.length) revert LengthMismatch();
        _initializeOwner(owner_);
        for (uint256 i = 0; i < tokens.length; ++i) {
            amountOf[tokens[i]] = amounts[i];
            emit AmountSet(tokens[i], amounts[i]);
        }
    }

    /// @notice Sets what one claim of `token` gives; zero stops offering it.
    function setAmount(address token, uint256 amount) external onlyOwner {
        amountOf[token] = amount;
        emit AmountSet(token, amount);
    }

    /// @notice Mints without the limit, to set up the testnet: the first
    ///         liquidity, test accounts.
    function grant(address token, address to, uint256 amount) external onlyOwner {
        emit Granted(token, to, amount);
        IMintable(token).mint(to, amount);
    }

    /// @notice Gives the caller the amount of `token`, once per `PERIOD`.
    function claim(address token) external {
        uint256 amount = amountOf[token];
        if (amount == 0) revert NotOffered();
        uint64 nextAt = nextClaimAt(token, msg.sender);
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp < nextAt) revert TooSoon(nextAt);
        // forge-lint: disable-next-line(unsafe-typecast)
        lastClaim[token][msg.sender] = uint64(block.timestamp);
        emit Claimed(token, msg.sender, amount);
        IMintable(token).mint(msg.sender, amount);
    }

    /// @notice The time from which `wallet` may claim `token` again; zero
    ///         if it never claimed.
    function nextClaimAt(address token, address wallet) public view returns (uint64) {
        uint64 last = lastClaim[token][wallet];
        return last == 0 ? 0 : last + PERIOD;
    }
}
