// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Ownable} from "solady/auth/Ownable.sol";
import {MerkleProofLib} from "solady/utils/MerkleProofLib.sol";
import {ReentrancyGuard} from "solady/utils/ReentrancyGuard.sol";
import {SafeTransferLib} from "solady/utils/SafeTransferLib.sol";
import {IBatchManager} from "./interfaces/IBatchManager.sol";
import {IVault} from "./interfaces/IVault.sol";

/// @notice Holds every deposited token. Money leaves only against a proof
/// under the withdrawals root of a finalized batch, once per withdrawal, and
/// never more of a token than was deposited.
///
/// Deposits form a queue. Each is recorded with the amount that actually
/// arrived (a token may charge a fee on transfer) and with the hash of the
/// queue up to it; a batch header names how far the engine has applied the
/// queue and that hash, so validators cannot skip or change a deposit.
///
/// The address of this contract is the `verifyingContract` of the EIP-712
/// domain users sign orders for.
contract Vault is IVault, Ownable, ReentrancyGuard {
    using SafeTransferLib for address;

    /// @notice One leaf of a withdrawals root, as the engine writes it.
    struct Withdrawal {
        // Counts every withdrawal since genesis.
        uint64 index;
        address account;
        address to;
        address token;
        uint128 amount;
    }

    /// @custom:storage-location erc7201:gothamdex.storage.Vault
    struct VaultStorage {
        address batchManager;
        address guardian;
        // Withdrawals are stopped until this time.
        uint64 pausedUntil;
        mapping(address token => bool) tokenAllowed;
        uint64 depositCount;
        mapping(uint64 count => bytes32) depositHashAt;
        mapping(uint64 index => uint64) depositTime;
        mapping(address token => uint256) totalDeposited;
        mapping(address token => uint256) totalWithdrawn;
        mapping(uint256 word => uint256) withdrawnBitmap;
        // Reserved for agent keys (after the MVP): account => agent => expiry.
        mapping(address account => mapping(address agent => uint64)) agents;
        address escapeHatch;
        // Decimals of each token when it was listed, plus one; zero for a
        // token that was never listed.
        mapping(address token => uint8) tokenDecimals;
    }

    // keccak256(abi.encode(uint256(keccak256("gothamdex.storage.Vault")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant STORAGE_LOCATION = bytes32(
        uint256(keccak256(abi.encode(uint256(keccak256("gothamdex.storage.Vault")) - 1)))
            & ~uint256(0xff)
    );

    /// @notice Longest a guardian can stop withdrawals.
    uint64 public constant MAX_PAUSE = 72 hours;
    /// @notice After a pause ends, none can start for this long. Without it
    /// a guardian could chain pauses and hold withdrawals for good.
    uint64 public constant PAUSE_COOLDOWN = 7 days;

    /// @notice The most decimals a listed token may have. The exchange keeps
    /// amounts in the smallest unit of each token.
    uint8 public constant MAX_DECIMALS = 18;

    event TokenAllowed(address indexed token, bool allowed);
    event BatchManagerSet(address batchManager);
    event GuardianSet(address guardian);
    event EscapeHatchSet(address escapeHatch);
    event ExitPaid(address indexed token, address indexed to, uint256 amount);
    event Deposited(
        uint64 indexed index,
        address indexed account,
        address indexed token,
        uint256 amount,
        bytes32 queueHash
    );
    event Withdrawn(
        uint64 indexed index, address indexed account, address to, address token, uint256 amount
    );
    event WithdrawalsPaused(uint64 until);
    event WithdrawalsResumed();

    error TokenNotAllowed();
    error NotAToken();
    error TooManyDecimals();
    error DecimalsChanged();
    error NothingReceived();
    error AmountTooLarge();
    error BatchManagerAlreadySet();
    error EscapeHatchAlreadySet();
    error NotEscapeHatch();
    error ExchangeFrozen();
    error ZeroAddress();
    error BadProof();
    error AlreadyWithdrawn();
    error MoreThanDeposited();
    error WithdrawalsArePaused();
    error NotGuardian();
    error PauseTooLong();
    error PauseTooSoon();

    constructor(address owner_) {
        _initializeOwner(owner_);
    }

    function _s() private pure returns (VaultStorage storage s) {
        bytes32 location = STORAGE_LOCATION;
        assembly {
            s.slot := location
        }
    }

    // ------------------------------------------------------------------ admin

    /// @notice Lists or delists a token for deposits. Tokens already held
    /// can always be withdrawn.
    /// @dev A listed token must be a contract that reports its decimals, at
    /// most `MAX_DECIMALS`; they are kept, and a deposit is refused when the
    /// token reports others later, because the exchange was set up for the
    /// units of the listing. What cannot be checked here and is left to
    /// whoever lists: the token must not change balances on its own (a
    /// rebasing token is listed only in its wrapped form). A token that
    /// takes a fee on transfer is credited for what arrives.
    function setTokenAllowed(address token, bool allowed) external onlyOwner {
        VaultStorage storage s = _s();
        if (allowed) {
            uint8 decimals = _decimals(token);
            if (decimals > MAX_DECIMALS) revert TooManyDecimals();
            uint8 kept = s.tokenDecimals[token];
            // Listed again after a delisting: with the units it had.
            if (kept != 0 && kept != decimals + 1) revert DecimalsChanged();
            s.tokenDecimals[token] = decimals + 1;
        }
        s.tokenAllowed[token] = allowed;
        emit TokenAllowed(token, allowed);
    }

    /// @dev What `token.decimals()` returns. Reverts for an address without
    /// code or a contract that does not answer with one small number.
    function _decimals(address token) private view returns (uint8) {
        if (token.code.length == 0) revert NotAToken();
        (bool ok, bytes memory data) = token.staticcall(abi.encodeWithSignature("decimals()"));
        if (!ok || data.length != 32) revert NotAToken();
        uint256 decimals = abi.decode(data, (uint256));
        if (decimals > type(uint8).max - 1) revert TooManyDecimals();
        // forge-lint: disable-next-line(unsafe-typecast)
        return uint8(decimals);
    }

    /// @notice Names the contract whose finalized roots release money. Set
    /// once: the owner cannot later point the Vault at roots of its own.
    function setBatchManager(address batchManager_) external onlyOwner {
        VaultStorage storage s = _s();
        if (s.batchManager != address(0)) revert BatchManagerAlreadySet();
        s.batchManager = batchManager_;
        emit BatchManagerSet(batchManager_);
    }

    /// @notice Names the contract that pays accounts out after a freeze.
    /// Set once, like the batch manager, and for the same reason.
    function setEscapeHatch(address escapeHatch_) external onlyOwner {
        if (escapeHatch_ == address(0)) revert ZeroAddress();
        VaultStorage storage s = _s();
        if (s.escapeHatch != address(0)) revert EscapeHatchAlreadySet();
        s.escapeHatch = escapeHatch_;
        emit EscapeHatchSet(escapeHatch_);
    }

    function setGuardian(address guardian_) external onlyOwner {
        _s().guardian = guardian_;
        emit GuardianSet(guardian_);
    }

    // --------------------------------------------------------------- guardian

    /// @notice Stops withdrawals for at most 72 hours when a dangerous fault
    /// is found. The guardian can do nothing else: it cannot move money,
    /// stop deposits or change a root.
    function pauseWithdrawals(uint64 duration) external {
        VaultStorage storage s = _s();
        if (msg.sender != s.guardian) revert NotGuardian();
        if (duration == 0 || duration > MAX_PAUSE) revert PauseTooLong();
        if (s.pausedUntil != 0 && block.timestamp < s.pausedUntil + PAUSE_COOLDOWN) {
            revert PauseTooSoon();
        }
        s.pausedUntil = uint64(block.timestamp) + duration;
        emit WithdrawalsPaused(s.pausedUntil);
    }

    /// @notice Ends a pause early. The cooldown still runs from the time the
    /// pause was set to end.
    function resumeWithdrawals() external {
        VaultStorage storage s = _s();
        if (msg.sender != s.guardian && msg.sender != owner()) revert NotGuardian();
        if (block.timestamp < s.pausedUntil) {
            s.pausedUntil = uint64(block.timestamp);
            emit WithdrawalsResumed();
        }
    }

    // --------------------------------------------------------------- deposits

    /// @notice Deposits `amount` of `token`, which the caller has approved,
    /// to the caller's account on the exchange.
    function deposit(address token, uint256 amount) external {
        _deposit(msg.sender, token, amount);
    }

    /// @notice Deposits to another account.
    function depositFor(address account, address token, uint256 amount) external {
        _deposit(account, token, amount);
    }

    function _deposit(address account, address token, uint256 amount) private nonReentrant {
        VaultStorage storage s = _s();
        if (!s.tokenAllowed[token]) revert TokenNotAllowed();
        // No batch will ever apply a deposit made after the freeze.
        if (s.batchManager != address(0) && IBatchManager(s.batchManager).frozen()) {
            revert ExchangeFrozen();
        }

        if (_decimals(token) + 1 != s.tokenDecimals[token]) revert DecimalsChanged();

        // What arrived, not what was sent, is what the account is credited.
        uint256 before = token.balanceOf(address(this));
        token.safeTransferFrom(msg.sender, address(this), amount);
        uint256 received = token.balanceOf(address(this)) - before;
        if (received == 0) revert NothingReceived();
        if (received > type(uint128).max) revert AmountTooLarge();

        uint64 index = s.depositCount;
        bytes32 queueHash =
            keccak256(abi.encode(s.depositHashAt[index], uint256(index), account, token, received));
        s.depositCount = index + 1;
        s.depositHashAt[index + 1] = queueHash;
        s.depositTime[index] = uint64(block.timestamp);
        s.totalDeposited[token] += received;
        emit Deposited(index, account, token, received, queueHash);
    }

    // ------------------------------------------------------------ withdrawals

    /// @notice Pays a withdrawal the engine granted, against a proof under
    /// the withdrawals root of a finalized batch. Anyone may call; the money
    /// goes to the address the account signed for.
    function withdraw(uint64 batchId, Withdrawal calldata w, bytes32[] calldata proof)
        external
        nonReentrant
    {
        VaultStorage storage s = _s();
        if (block.timestamp < s.pausedUntil) revert WithdrawalsArePaused();

        bytes32 root = IBatchManager(s.batchManager).finalizedWithdrawalsRoot(batchId);
        bytes32 leaf = withdrawalLeaf(w);
        if (!MerkleProofLib.verifyCalldata(proof, root, leaf)) revert BadProof();

        uint256 word = w.index >> 8;
        uint256 bit = 1 << (w.index & 0xff);
        if (s.withdrawnBitmap[word] & bit != 0) revert AlreadyWithdrawn();
        s.withdrawnBitmap[word] |= bit;

        uint256 total = s.totalWithdrawn[w.token] + w.amount;
        if (total > s.totalDeposited[w.token]) revert MoreThanDeposited();
        s.totalWithdrawn[w.token] = total;

        w.token.safeTransfer(w.to, w.amount);
        emit Withdrawn(w.index, w.account, w.to, w.token, w.amount);
    }

    /// @inheritdoc IVault
    /// @dev A guardian's pause holds these payments too, for the same
    /// bounded time.
    function payExit(address token, address to, uint256 amount) external nonReentrant {
        VaultStorage storage s = _s();
        if (msg.sender != s.escapeHatch) revert NotEscapeHatch();
        if (block.timestamp < s.pausedUntil) revert WithdrawalsArePaused();
        uint256 total = s.totalWithdrawn[token] + amount;
        if (total > s.totalDeposited[token]) revert MoreThanDeposited();
        s.totalWithdrawn[token] = total;
        emit ExitPaid(token, to, amount);
        token.safeTransfer(to, amount);
    }

    /// @notice `keccak256(abi.encode(index, account, to, token, amount))`.
    /// A leaf hashes 160 bytes and a node of the tree 64, so one can never
    /// be taken for the other.
    function withdrawalLeaf(Withdrawal calldata w) public pure returns (bytes32) {
        return keccak256(abi.encode(uint256(w.index), w.account, w.to, w.token, uint256(w.amount)));
    }

    // ------------------------------------------------------------------ views

    function batchManager() external view returns (address) {
        return _s().batchManager;
    }

    function escapeHatch() external view returns (address) {
        return _s().escapeHatch;
    }

    function guardian() external view returns (address) {
        return _s().guardian;
    }

    function pausedUntil() external view returns (uint64) {
        return _s().pausedUntil;
    }

    function tokenAllowed(address token) external view returns (bool) {
        return _s().tokenAllowed[token];
    }

    /// @notice Decimals of a token as they were when it was listed. Reverts
    /// for a token that never was.
    function tokenDecimals(address token) external view returns (uint8) {
        uint8 kept = _s().tokenDecimals[token];
        if (kept == 0) revert TokenNotAllowed();
        return kept - 1;
    }

    function depositCount() external view returns (uint64) {
        return _s().depositCount;
    }

    function depositHashAt(uint64 count) external view returns (bytes32) {
        return _s().depositHashAt[count];
    }

    function depositTime(uint64 index) external view returns (uint64) {
        return _s().depositTime[index];
    }

    function totalDeposited(address token) external view returns (uint256) {
        return _s().totalDeposited[token];
    }

    function totalWithdrawn(address token) external view returns (uint256) {
        return _s().totalWithdrawn[token];
    }

    function isWithdrawn(uint64 index) external view returns (bool) {
        return _s().withdrawnBitmap[index >> 8] & (1 << (index & 0xff)) != 0;
    }
}
