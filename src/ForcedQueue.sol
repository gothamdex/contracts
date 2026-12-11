// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Ownable} from "solady/auth/Ownable.sol";
import {SafeTransferLib} from "solady/utils/SafeTransferLib.sol";
import {IBatchManager} from "./interfaces/IBatchManager.sol";
import {IForcedQueue} from "./interfaces/IForcedQueue.sol";

/// @notice The way out that validators cannot close. A user who is ignored
/// off-chain sends a request here, on L1. Every batch header names how far
/// the engine has applied this queue; if a request is left unapplied past
/// the deadline, anyone may freeze the exchange, and users then leave through
/// the escape hatch.
///
/// Only actions that protect the right to leave are accepted: cancel every
/// order, withdraw, reduce a position, and leave entirely. Ordinary trading
/// does not go through L1.
///
/// The sender of a request is the account it acts on. Nobody can force an
/// action on the account of another.
contract ForcedQueue is IForcedQueue, Ownable {
    enum Kind {
        // Cancel every open order of the account.
        CancelAll,
        // Withdraw `amount` of `token` to the account's own address.
        Withdraw,
        // Close up to `qty` lots of the position in `market`, at a price no
        // worse than `limitPrice`: not below it when selling out of a long,
        // not above it when buying back a short.
        Reduce,
        // Cancel every order and withdraw every free balance.
        Exit
    }

    /// @notice One request, as the engine reads it.
    struct Request {
        uint64 index;
        Kind kind;
        address account;
        address token;
        uint128 amount;
        uint32 market;
        uint64 qty;
        uint64 limitPrice;
    }

    /// @notice The fee can never be set above this, so that it cannot be
    /// used to price users out of the queue.
    uint256 public constant MAX_FEE = 0.05 ether;

    IBatchManager public immutable batchManager;
    /// @notice Seconds validators have to apply a request.
    uint64 public immutable deadline;

    /// @notice Paid with each request, against spam. In wei.
    uint256 public fee;
    address public treasury;

    uint64 public count;
    mapping(uint64 count_ => bytes32) public hashAt;
    mapping(uint64 index => uint64) public timeAt;

    event Requested(
        uint64 indexed index,
        address indexed account,
        Kind kind,
        address token,
        uint128 amount,
        uint32 market,
        uint64 qty,
        uint64 limitPrice,
        bytes32 queueHash
    );
    event FeeSet(uint256 fee);
    event TreasurySet(address treasury);
    event FeesCollected(address indexed to, uint256 amount);

    error WrongFee();
    error FeeTooHigh();
    error ZeroAddress();
    error ZeroAmount();
    error ZeroDeadline();
    error NothingWaiting();
    error NotOverdue();

    constructor(
        address owner_,
        IBatchManager batchManager_,
        uint64 deadline_,
        uint256 fee_,
        address treasury_
    ) {
        if (address(batchManager_) == address(0) || treasury_ == address(0)) {
            revert ZeroAddress();
        }
        if (deadline_ == 0) revert ZeroDeadline();
        if (fee_ > MAX_FEE) revert FeeTooHigh();
        _initializeOwner(owner_);
        batchManager = batchManager_;
        deadline = deadline_;
        fee = fee_;
        treasury = treasury_;
    }

    function setFee(uint256 fee_) external onlyOwner {
        if (fee_ > MAX_FEE) revert FeeTooHigh();
        fee = fee_;
        emit FeeSet(fee_);
    }

    function setTreasury(address treasury_) external onlyOwner {
        if (treasury_ == address(0)) revert ZeroAddress();
        treasury = treasury_;
        emit TreasurySet(treasury_);
    }

    /// @notice Sends the fees paid so far to the treasury. Anyone may call.
    function collectFees() external {
        uint256 amount = address(this).balance;
        address to = treasury;
        emit FeesCollected(to, amount);
        SafeTransferLib.safeTransferETH(to, amount);
    }

    /// @notice Cancel every open order of the sender.
    function forceCancelAll() external payable returns (uint64) {
        return _push(Kind.CancelAll, address(0), 0, 0, 0, 0);
    }

    /// @notice Withdraw `amount` of `token` to the sender's address. The
    /// engine pays what the account can spare, at most `amount`.
    function forceWithdraw(address token, uint128 amount) external payable returns (uint64) {
        if (token == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroAmount();
        return _push(Kind.Withdraw, token, amount, 0, 0, 0);
    }

    /// @notice Close up to `qty` lots of the sender's position in `market`
    /// at a price no worse than `limitPrice` (in ticks).
    function forceReduce(uint32 market, uint64 qty, uint64 limitPrice)
        external
        payable
        returns (uint64)
    {
        if (qty == 0) revert ZeroAmount();
        return _push(Kind.Reduce, address(0), 0, market, qty, limitPrice);
    }

    /// @notice Cancel every order of the sender and withdraw every free
    /// balance to the sender's address.
    function requestExit() external payable returns (uint64) {
        return _push(Kind.Exit, address(0), 0, 0, 0, 0);
    }

    /// @notice Freezes the exchange if the oldest request the validators
    /// have not applied is past its deadline. Anyone may call.
    /// @dev "Applied" is read from the last batch that is submitted and not
    ///      cancelled. If that batch is cancelled later, the count goes back
    ///      and the request is waiting again, with its original time.
    function freeze() external {
        uint64 applied = batchManager.forcedCount();
        if (applied >= count) revert NothingWaiting();
        if (block.timestamp <= uint256(timeAt[applied]) + deadline) revert NotOverdue();
        batchManager.freeze();
    }

    /// @notice The link of the queue hash for one request:
    /// `keccak256(abi.encode(previous, index, kind, account, token, amount, market, qty, limitPrice))`.
    function link(bytes32 previous, Request memory r) public pure returns (bytes32) {
        return keccak256(
            abi.encode(
                previous,
                uint256(r.index),
                uint256(uint8(r.kind)),
                r.account,
                r.token,
                uint256(r.amount),
                uint256(r.market),
                uint256(r.qty),
                uint256(r.limitPrice)
            )
        );
    }

    function _push(
        Kind kind,
        address token,
        uint128 amount,
        uint32 market,
        uint64 qty,
        uint64 limitPrice
    ) internal returns (uint64 index) {
        if (msg.value != fee) revert WrongFee();
        index = count;
        Request memory r = Request({
            index: index,
            kind: kind,
            account: msg.sender,
            token: token,
            amount: amount,
            market: market,
            qty: qty,
            limitPrice: limitPrice
        });
        bytes32 queueHash = link(hashAt[index], r);
        count = index + 1;
        hashAt[index + 1] = queueHash;
        timeAt[index] = uint64(block.timestamp);
        emit Requested(index, msg.sender, kind, token, amount, market, qty, limitPrice, queueHash);
    }
}
