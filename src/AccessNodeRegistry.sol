// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Ownable} from "solady/auth/Ownable.sol";
import {SafeTransferLib} from "solady/utils/SafeTransferLib.sol";

/// @notice The public list of access nodes. Anyone may join by paying the
/// registration fee once; the fee is not returned, so there is nothing to
/// claim later and an access node never needs gas again.
///
/// The registry holds only a key and a pointer. The endpoints of a node are
/// published off-chain in a list signed with the registered key, so they can
/// change without a transaction.
contract AccessNodeRegistry is Ownable {
    struct AccessNode {
        // Ed25519 key that signs the node's endpoint list and receipts.
        bytes32 pubkey;
        uint64 registeredAt;
        // A domain name where the signed endpoint list is found.
        string discovery;
    }

    /// @notice The fee can never be set above this, so that it cannot be
    /// used to close the registry.
    uint256 public constant MAX_FEE = 0.5 ether;
    /// @notice Longest domain name.
    uint256 public constant MAX_DISCOVERY_LENGTH = 253;
    uint256 public constant MAX_META_LENGTH = 512;

    /// @notice Paid once at registration. In wei.
    uint256 public fee;
    address public treasury;

    mapping(address operator => AccessNode) internal _nodes;
    mapping(bytes32 pubkey => address operator) public operatorOf;
    address[] internal _operators;

    event Registered(
        address indexed operator, bytes32 indexed pubkey, string discovery, string meta
    );
    event FeeSet(uint256 fee);
    event TreasurySet(address treasury);

    error WrongFee();
    error FeeTooHigh();
    error AlreadyRegistered();
    error KeyAlreadyUsed();
    error ZeroKey();
    error ZeroAddress();
    error BadDiscovery();
    error MetaTooLong();

    constructor(address owner_, uint256 fee_, address treasury_) {
        if (treasury_ == address(0)) revert ZeroAddress();
        if (fee_ > MAX_FEE) revert FeeTooHigh();
        _initializeOwner(owner_);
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

    /// @notice Registers the caller as an access node. Once: there is no
    /// update and no removal.
    /// @param meta Free text for explorers; kept in the event only.
    function register(bytes32 pubkey, string calldata discovery, string calldata meta)
        external
        payable
    {
        if (msg.value != fee) revert WrongFee();
        if (pubkey == bytes32(0)) revert ZeroKey();
        if (_nodes[msg.sender].registeredAt != 0) revert AlreadyRegistered();
        if (operatorOf[pubkey] != address(0)) revert KeyAlreadyUsed();
        uint256 length = bytes(discovery).length;
        if (length == 0 || length > MAX_DISCOVERY_LENGTH) revert BadDiscovery();
        if (bytes(meta).length > MAX_META_LENGTH) revert MetaTooLong();

        _nodes[msg.sender] = AccessNode({
            pubkey: pubkey, registeredAt: uint64(block.timestamp), discovery: discovery
        });
        operatorOf[pubkey] = msg.sender;
        _operators.push(msg.sender);
        emit Registered(msg.sender, pubkey, discovery, meta);
        SafeTransferLib.safeTransferETH(treasury, msg.value);
    }

    function count() external view returns (uint256) {
        return _operators.length;
    }

    function node(address operator) external view returns (AccessNode memory) {
        return _nodes[operator];
    }

    /// @notice Up to `limit` access nodes from position `from`, in the order
    /// they registered.
    function list(uint256 from, uint256 limit)
        external
        view
        returns (address[] memory operators, AccessNode[] memory nodes)
    {
        uint256 total = _operators.length;
        if (from > total) from = total;
        uint256 n = total - from;
        if (n > limit) n = limit;
        operators = new address[](n);
        nodes = new AccessNode[](n);
        for (uint256 i = 0; i < n; ++i) {
            address operator = _operators[from + i];
            operators[i] = operator;
            nodes[i] = _nodes[operator];
        }
    }
}
