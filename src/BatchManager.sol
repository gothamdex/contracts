// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Ownable} from "solady/auth/Ownable.sol";
import {BLS} from "solady/utils/ext/ithaca/BLS.sol";
import {IBatchManager} from "./interfaces/IBatchManager.sol";
import {IForcedQueue} from "./interfaces/IForcedQueue.sol";
import {IVault} from "./interfaces/IVault.sol";
import {BatchHeader, BatchHeaderLib} from "./libraries/BatchHeaderLib.sol";
import {BlsCertLib} from "./libraries/BlsCertLib.sol";
import {ValidatorRegistry} from "./ValidatorRegistry.sol";

/// @notice Receives batch headers. A header is accepted only if it continues
/// the chain of state roots, has applied the deposit queue far enough, names
/// the forced queue truthfully, and is signed by more than two thirds of the committee of its epoch.
///
/// An accepted root waits for the challenge period before it is final and
/// can release withdrawals. Cancelling a root in that time cancels every
/// root after it, because each was built on it.
contract BatchManager is IBatchManager, Ownable {
    struct Batch {
        bytes32 headerHash;
        bytes32 stateRoot;
        bytes32 withdrawalsRoot;
        uint64 submittedAt;
        uint64 depositCount;
        uint64 forcedCount;
        // keccak256 of the bitmap of the certificate, so that a proof
        // against the batch can name who signed it.
        bytes32 signersHash;
    }

    ValidatorRegistry public immutable registry;
    IVault public immutable vault;
    /// @notice Seconds a root waits before it can be finalized.
    uint64 public immutable challengePeriod;
    /// @notice A deposit older than this must have been applied by a new batch.
    uint64 public immutable maxDepositDelay;
    /// @notice State root before the first batch.
    bytes32 public immutable genesisStateRoot;

    /// @notice Last batch that is submitted and not cancelled.
    uint64 public tip;
    /// @notice Last batch that is final.
    uint64 public finalizedTip;
    /// @notice Module allowed to cancel a root within the challenge period.
    /// Zero until disputes are deployed.
    address public disputer;
    /// @notice The L1 queue of forced requests. Set once.
    IForcedQueue public forcedQueue;
    /// @notice Set by the forced queue when validators left a request past
    /// its deadline. No batch is accepted after that; batches already
    /// submitted still finish their challenge period.
    bool public frozen;

    mapping(uint64 batchId => Batch) internal _batches;

    event BatchSubmitted(
        uint64 indexed batchId, bytes32 headerHash, bytes32 stateRoot, uint256 signers
    );
    event BatchFinalized(uint64 indexed batchId);
    event BatchesCancelled(uint64 indexed fromBatchId, uint64 toBatchId);
    event DisputerSet(address disputer);
    event ForcedQueueSet(address forcedQueue);
    event Frozen();

    error IsFrozen();
    error WrongBatchId();
    error WrongPrevStateRoot();
    error MalformedHeader();
    error WrongEpoch();
    error DepositsGoBack();
    error UnknownDeposits();
    error WrongDepositQueueHash();
    error DepositSkipped();
    error BadCertificate();
    error NoQuorum();
    error NotNext();
    error ChallengePeriodNotOver();
    error NotDisputer();
    error NotPending();
    error NotFinalized();
    error NotForcedQueue();
    error ForcedQueueAlreadySet();
    error ForcedQueueNotSet();
    error ForcedGoBack();
    error UnknownForced();
    error WrongForcedQueueHash();
    error ZeroAddress();

    constructor(
        address owner_,
        ValidatorRegistry registry_,
        IVault vault_,
        uint64 challengePeriod_,
        uint64 maxDepositDelay_,
        bytes32 genesisStateRoot_
    ) {
        _initializeOwner(owner_);
        registry = registry_;
        vault = vault_;
        challengePeriod = challengePeriod_;
        maxDepositDelay = maxDepositDelay_;
        genesisStateRoot = genesisStateRoot_;
    }

    function setDisputer(address disputer_) external onlyOwner {
        disputer = disputer_;
        emit DisputerSet(disputer_);
    }

    /// @notice Sets the forced queue, once: afterwards nobody can take the
    /// way out away or point it elsewhere.
    function setForcedQueue(IForcedQueue forcedQueue_) external onlyOwner {
        if (address(forcedQueue_) == address(0)) revert ZeroAddress();
        if (address(forcedQueue) != address(0)) revert ForcedQueueAlreadySet();
        forcedQueue = forcedQueue_;
        emit ForcedQueueSet(address(forcedQueue_));
    }

    /// @notice Stops the exchange for good: called by the forced queue when
    /// a request was left past its deadline. Users then leave through the
    /// escape hatch.
    function freeze() external {
        if (msg.sender != address(forcedQueue)) revert NotForcedQueue();
        frozen = true;
        emit Frozen();
    }

    /// @notice Submits the next batch header with the certificate of its
    /// committee. Anyone may call: the certificate is the authority.
    /// @param signers Bitmap over the committee of `header.epoch`.
    function submitBatch(
        BatchHeader calldata header,
        bytes calldata signers,
        BLS.G2Point calldata signature
    ) external {
        if (frozen) revert IsFrozen();
        uint64 previous = tip;
        if (header.batchId != previous + 1) revert WrongBatchId();
        Batch storage last = _batches[previous];
        bytes32 prevRoot = previous == 0 ? genesisStateRoot : last.stateRoot;
        if (header.prevStateRoot != prevRoot) revert WrongPrevStateRoot();
        if (!BatchHeaderLib.isWellFormed(header)) revert MalformedHeader();
        if (header.epoch != registry.epoch()) revert WrongEpoch();

        _checkDeposits(header, previous == 0 ? 0 : last.depositCount);
        _checkForced(header, previous == 0 ? 0 : last.forcedCount);

        bytes32 headerHash = BatchHeaderLib.hash(header);
        bytes32 digest = BatchHeaderLib.signingDigest(headerHash, block.chainid, address(this));
        BLS.G1Point[] memory keys = registry.committee(header.epoch);
        (bool ok, uint256 count) =
            BlsCertLib.verify(digest, keys, signers, signature, registry.negG1());
        if (!ok) revert BadCertificate();
        if (!BlsCertLib.isQuorum(count, keys.length)) revert NoQuorum();

        _batches[header.batchId] = Batch({
            headerHash: headerHash,
            stateRoot: header.stateRoot,
            withdrawalsRoot: header.withdrawalsRoot,
            submittedAt: uint64(block.timestamp),
            depositCount: header.depositCount,
            forcedCount: header.forcedCount,
            signersHash: keccak256(signers)
        });
        tip = header.batchId;
        emit BatchSubmitted(header.batchId, headerHash, header.stateRoot, count);
    }

    /// @dev The engine applies the deposit queue in order. The header says
    /// how far, and must name the Vault's own hash of the queue at that
    /// point. It may lag behind the Vault, but not leave a deposit waiting
    /// longer than `maxDepositDelay`.
    function _checkDeposits(BatchHeader calldata header, uint64 appliedBefore) internal view {
        if (header.depositCount < appliedBefore) revert DepositsGoBack();
        uint64 made = vault.depositCount();
        if (header.depositCount > made) revert UnknownDeposits();
        if (header.depositQueueHash != vault.depositHashAt(header.depositCount)) {
            revert WrongDepositQueueHash();
        }
        if (
            header.depositCount < made
                && vault.depositTime(header.depositCount) + maxDepositDelay <= block.timestamp
        ) revert DepositSkipped();
    }

    /// @dev The engine applies the forced queue in order as well. A header
    /// may lag behind the queue: the penalty for leaving a request too long
    /// is `ForcedQueue.freeze`, not a rejected batch, so that the batches
    /// already agreed can still be posted.
    function _checkForced(BatchHeader calldata header, uint64 appliedBefore) internal view {
        IForcedQueue queue = forcedQueue;
        if (address(queue) == address(0)) revert ForcedQueueNotSet();
        if (header.forcedCount < appliedBefore) revert ForcedGoBack();
        if (header.forcedCount > queue.count()) revert UnknownForced();
        if (header.forcedQueueHash != queue.hashAt(header.forcedCount)) {
            revert WrongForcedQueueHash();
        }
    }

    /// @notice Makes the next root final once its challenge period is over.
    function finalize(uint64 batchId) external {
        if (batchId != finalizedTip + 1 || batchId > tip) revert NotNext();
        if (block.timestamp < _batches[batchId].submittedAt + challengePeriod) {
            revert ChallengePeriodNotOver();
        }
        finalizedTip = batchId;
        emit BatchFinalized(batchId);
    }

    /// @notice Cancels a root that is not final, and with it every later
    /// one. Headers are then submitted again from `batchId`.
    function cancelFrom(uint64 batchId) external {
        if (msg.sender != disputer) revert NotDisputer();
        if (batchId <= finalizedTip || batchId > tip) revert NotPending();
        uint64 last = tip;
        tip = batchId - 1;
        emit BatchesCancelled(batchId, last);
    }

    /// @inheritdoc IBatchManager
    function finalizedWithdrawalsRoot(uint64 batchId) external view returns (bytes32) {
        if (batchId == 0 || batchId > finalizedTip) revert NotFinalized();
        return _batches[batchId].withdrawalsRoot;
    }

    /// @inheritdoc IBatchManager
    function finalizedHeaderHash(uint64 batchId) external view returns (bytes32) {
        if (batchId == 0 || batchId > finalizedTip) revert NotFinalized();
        return _batches[batchId].headerHash;
    }

    /// @inheritdoc IBatchManager
    function forcedCount() external view returns (uint64) {
        return tip == 0 ? 0 : _batches[tip].forcedCount;
    }

    /// @notice A batch that is submitted and not cancelled.
    function batch(uint64 batchId) external view returns (Batch memory) {
        if (batchId == 0 || batchId > tip) revert NotPending();
        return _batches[batchId];
    }

    function stateRoot() external view returns (bytes32) {
        return tip == 0 ? genesisStateRoot : _batches[tip].stateRoot;
    }
}
