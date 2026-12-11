// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title MintGate
/// @notice Who may mint a test token. On a local network anyone does. On a
///         public testnet whoever deployed the token names one minter, the
///         faucet, so that nobody mints more than the faucet gives.
abstract contract MintGate {
    address private immutable _DEPLOYER = msg.sender;

    /// @notice The only address that may mint, or zero when anyone may.
    address public minter;

    event MinterSet(address minter);

    error NotDeployer();
    error NotMinter();

    /// @notice Names the minter; zero opens minting to everyone again. Only
    ///         for whoever deployed the token.
    // forge-lint: disable-next-line(missing-zero-check)
    function setMinter(address minter_) external {
        if (msg.sender != _DEPLOYER) revert NotDeployer();
        minter = minter_;
        emit MinterSet(minter_);
    }

    function _checkMinter() internal view {
        address only = minter;
        if (only != address(0) && msg.sender != only) revert NotMinter();
    }
}
