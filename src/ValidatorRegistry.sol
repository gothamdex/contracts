// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Ownable} from "solady/auth/Ownable.sol";
import {SafeTransferLib} from "solady/utils/SafeTransferLib.sol";
import {BLS} from "solady/utils/ext/ithaca/BLS.sol";

/// @notice Who the validators are: their BLS keys, their stake, and the
/// committee of each epoch that signs batch headers.
///
/// A key is registered only with a proof of possession: a signature by that
/// key over a message that names this registry, the chain, the operator and
/// the key. Without it a validator could register a key built from the
/// others' keys and sign for them.
contract ValidatorRegistry is Ownable {
    using SafeTransferLib for address;

    enum Status {
        None,
        Active,
        Exiting,
        Exited
    }

    struct Validator {
        address operator;
        Status status;
        // When an exiting validator may take its stake.
        uint64 exitAt;
        uint128 stake;
        BLS.G1Point pubkey;
    }

    bytes32 public constant POP_TAG = keccak256("GothamDEX BLS proof of possession v0");

    /// @notice Token validators stake.
    address public immutable stakeToken;

    uint128 public minStake;
    /// @notice Seconds between asking to leave and taking the stake back, so
    /// that a validator can still be slashed for what it signed.
    uint64 public exitDelay;
    /// @notice While set, only listed operators may register.
    bool public whitelistOnly = true;
    /// @notice Module allowed to slash. Zero until disputes are deployed.
    address public slasher;
    /// @notice Where slashed stake goes.
    address public treasury;
    /// @notice Number of the current committee. Epoch 0 has no committee.
    uint64 public epoch;

    mapping(address operator => bool) public whitelisted;
    mapping(address operator => uint256) public indexPlusOne;
    mapping(bytes32 keyHash => bool) public keyUsed;

    Validator[] internal _validators;
    mapping(uint64 epoch => uint32[]) internal _committee;
    BLS.G1Point internal _negG1;

    event WhitelistChanged(address indexed operator, bool allowed);
    event WhitelistModeChanged(bool whitelistOnly);
    event Registered(
        uint256 indexed index, address indexed operator, bytes32 keyHash, uint256 stake
    );
    event ExitRequested(uint256 indexed index, uint64 exitAt);
    event StakeWithdrawn(uint256 indexed index, uint256 amount);
    event Slashed(uint256 indexed index, uint256 amount);
    event EpochAdvanced(uint64 indexed epoch, uint256 size);
    event ParametersChanged(uint128 minStake, uint64 exitDelay, address slasher, address treasury);

    error NotWhitelisted();
    error AlreadyRegistered();
    error KeyAlreadyUsed();
    error StakeTooLow();
    error BadProofOfPossession();
    error NotActive();
    error NotExiting();
    error TooEarly();
    error NotSlasher();
    error EmptyCommittee();
    error ZeroAddress();

    /// @param negG1_ The negated generator of G1, in EIP-2537 encoding.
    constructor(
        address owner_,
        address stakeToken_,
        uint128 minStake_,
        uint64 exitDelay_,
        address treasury_,
        BLS.G1Point memory negG1_
    ) {
        if (stakeToken_ == address(0) || treasury_ == address(0)) {
            revert ZeroAddress();
        }
        _initializeOwner(owner_);
        stakeToken = stakeToken_;
        minStake = minStake_;
        exitDelay = exitDelay_;
        treasury = treasury_;
        _negG1 = negG1_;
    }

    // ------------------------------------------------------------------ admin

    function setWhitelisted(address operator, bool allowed) external onlyOwner {
        whitelisted[operator] = allowed;
        emit WhitelistChanged(operator, allowed);
    }

    function setWhitelistOnly(bool whitelistOnly_) external onlyOwner {
        whitelistOnly = whitelistOnly_;
        emit WhitelistModeChanged(whitelistOnly_);
    }

    function setParameters(
        uint128 minStake_,
        uint64 exitDelay_,
        address slasher_,
        address treasury_
    ) external onlyOwner {
        // No slasher is a valid setting; slashed stake must have somewhere to go.
        if (treasury_ == address(0)) revert ZeroAddress();
        minStake = minStake_;
        exitDelay = exitDelay_;
        slasher = slasher_;
        treasury = treasury_;
        emit ParametersChanged(minStake_, exitDelay_, slasher_, treasury_);
    }

    /// @notice Starts a new epoch whose committee is every active validator.
    /// @dev Drawing a committee by stake and per shard comes with the
    /// committee rules of the settlement; until then every active validator
    /// signs headers.
    function advanceEpoch() external onlyOwner {
        uint64 next = epoch + 1;
        uint32[] storage members = _committee[next];
        uint256 n = _validators.length;
        for (uint256 i = 0; i < n; ++i) {
            if (_validators[i].status == Status.Active) members.push(uint32(i));
        }
        if (members.length == 0) revert EmptyCommittee();
        epoch = next;
        emit EpochAdvanced(next, members.length);
    }

    // ------------------------------------------------------------- validators

    /// @notice What a key signs to prove its holder registers it here.
    function popMessage(address operator, BLS.G1Point memory pubkey) public view returns (bytes32) {
        return keccak256(abi.encode(POP_TAG, block.chainid, address(this), operator, pubkey));
    }

    /// @notice Registers the caller as a validator with `stake` of the stake
    /// token, which the caller has approved.
    function register(BLS.G1Point calldata pubkey, BLS.G2Point calldata pop, uint256 stake)
        external
        returns (uint256 index)
    {
        if (whitelistOnly && !whitelisted[msg.sender]) revert NotWhitelisted();
        if (indexPlusOne[msg.sender] != 0) revert AlreadyRegistered();
        bytes32 keyHash = keccak256(abi.encode(pubkey));
        if (keyUsed[keyHash]) revert KeyAlreadyUsed();
        if (!_signedBy(popMessage(msg.sender, pubkey), pubkey, pop)) revert BadProofOfPossession();

        uint256 before = stakeToken.balanceOf(address(this));
        stakeToken.safeTransferFrom(msg.sender, address(this), stake);
        uint256 received = stakeToken.balanceOf(address(this)) - before;
        if (received < minStake || received > type(uint128).max) revert StakeTooLow();

        index = _validators.length;
        _validators.push(
            Validator({
                operator: msg.sender,
                status: Status.Active,
                exitAt: 0,
                stake: uint128(received),
                pubkey: pubkey
            })
        );
        indexPlusOne[msg.sender] = index + 1;
        keyUsed[keyHash] = true;
        emit Registered(index, msg.sender, keyHash, received);
    }

    /// @notice Asks to leave. The validator is in no committee from the next
    /// epoch on and may take its stake after the exit delay.
    function requestExit() external {
        Validator storage v = _own();
        if (v.status != Status.Active) revert NotActive();
        v.status = Status.Exiting;
        v.exitAt = uint64(block.timestamp) + exitDelay;
        emit ExitRequested(indexPlusOne[msg.sender] - 1, v.exitAt);
    }

    function withdrawStake() external {
        Validator storage v = _own();
        if (v.status != Status.Exiting) revert NotExiting();
        if (block.timestamp < v.exitAt) revert TooEarly();
        uint256 amount = v.stake;
        v.stake = 0;
        v.status = Status.Exited;
        stakeToken.safeTransfer(msg.sender, amount);
        emit StakeWithdrawn(indexPlusOne[msg.sender] - 1, amount);
    }

    /// @notice Takes stake from a validator, active or exiting, for the
    /// treasury. Only the dispute module calls this.
    function slash(uint256 index, uint256 amount) external {
        if (msg.sender != slasher) revert NotSlasher();
        Validator storage v = _validators[index];
        uint256 taken = amount > v.stake ? v.stake : amount;
        v.stake -= uint128(taken);
        stakeToken.safeTransfer(treasury, taken);
        emit Slashed(index, taken);
    }

    // ------------------------------------------------------------------ views

    function validatorCount() external view returns (uint256) {
        return _validators.length;
    }

    function validator(uint256 index) external view returns (Validator memory) {
        return _validators[index];
    }

    function committeeSize(uint64 epoch_) external view returns (uint256) {
        return _committee[epoch_].length;
    }

    /// @notice Keys of the committee of an epoch, in the order the signer
    /// bitmap of a certificate counts them.
    function committee(uint64 epoch_) external view returns (BLS.G1Point[] memory keys) {
        uint32[] storage members = _committee[epoch_];
        uint256 n = members.length;
        keys = new BLS.G1Point[](n);
        for (uint256 i = 0; i < n; ++i) {
            keys[i] = _validators[members[i]].pubkey;
        }
    }

    function committeeMembers(uint64 epoch_) external view returns (uint32[] memory) {
        return _committee[epoch_];
    }

    function negG1() external view returns (BLS.G1Point memory) {
        return _negG1;
    }

    // --------------------------------------------------------------- internal

    function _own() internal view returns (Validator storage) {
        uint256 plusOne = indexPlusOne[msg.sender];
        if (plusOne == 0) revert NotActive();
        return _validators[plusOne - 1];
    }

    /// @dev e(key, H(message)) * e(-G1, signature) == 1. The pairing
    /// precompile also checks that both points are in their subgroups.
    function _signedBy(bytes32 message, BLS.G1Point calldata key, BLS.G2Point calldata signature)
        internal
        view
        returns (bool)
    {
        BLS.G1Point[] memory g1 = new BLS.G1Point[](2);
        BLS.G2Point[] memory g2 = new BLS.G2Point[](2);
        g1[0] = key;
        g2[0] = BLS.hashToG2(abi.encodePacked(message));
        g1[1] = _negG1;
        g2[1] = signature;
        return BLS.pairing(g1, g2);
    }
}
