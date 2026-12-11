// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Ownable} from "solady/auth/Ownable.sol";
import {MerkleProofLib} from "solady/utils/MerkleProofLib.sol";
import {ReentrancyGuard} from "solady/utils/ReentrancyGuard.sol";
import {IBatchManager} from "./interfaces/IBatchManager.sol";
import {IVault} from "./interfaces/IVault.sol";
import {BatchHeader, BatchHeaderLib} from "./libraries/BatchHeaderLib.sol";

/// @notice The way out when the exchange is frozen: every account takes its
/// money from the Vault with a proof against the last finalized state, with
/// no validator, no website and no admin involved.
///
/// The steps, each open to anyone:
///
/// 1. `begin` once the exchange is frozen and no batch is pending: fixes the
///    state the exits are paid from, with the header of the last finalized
///    batch.
/// 2. `tally` the deposits that state had not applied yet. They are set
///    aside and go back to their senders in full with `refund`.
/// 3. `seal`: for each token, what the Vault holds is compared with what
///    that state owes. If the Vault is short of a token, every holder of
///    that token is paid the same share, whenever they come.
/// 4. `exit` with the account's leaf of the state tree and its proof.
///    Positions are closed at the prices committed in the same header: no
///    oracle is asked, and nobody chooses a price.
contract EscapeHatch is Ownable, ReentrancyGuard {
    /// @notice A deposit as the Vault chained it into its queue.
    struct Deposit {
        uint64 index;
        address account;
        address token;
        uint128 amount;
    }

    /// @notice The committed price of one market, with its unit and its
    /// funding sums: what a lot held long has paid in funding since the
    /// market opened and what a lot held short has received, times
    /// `FUNDING_SCALE`.
    struct Price {
        uint32 market;
        uint64 price;
        uint64 unit;
        int256 fundingLong;
        int256 fundingShort;
    }

    /// @dev As `FUNDING_SCALE` in `perp.rs` of the engine.
    int256 internal constant FUNDING_SCALE = 1e9;

    uint256 internal constant ONE = 1e18;
    uint256 private constant TOP_BIT = 1 << 255;
    /// @dev First word of every price leaf (`merkle.rs` of the engine).
    bytes32 public constant PRICE_TAG = keccak256("GothamDEX price leaf v0");

    IBatchManager public immutable batchManager;
    IVault public immutable vault;
    /// @notice The engine's number of the token perps are settled in.
    uint16 public immutable settlementTokenId;

    /// @notice Address of each token by the engine's number for it.
    mapping(uint16 id => address) public tokenOf;

    bool public begun;
    bool public sealedForExit;
    /// @notice Root of the accounts the exits are proved against.
    bytes32 public exitAccountsRoot;
    bytes32 public exitPricesRoot;
    /// @notice Deposits from this position on are not in that state.
    uint64 public exitDepositCount;
    /// @notice Deposits counted by `tally` so far.
    uint64 public tallied;

    address[] internal _liabilityTokens;
    mapping(address token => uint256) public liabilityOf;
    /// @notice Sum of the deposits of a token that go back to their senders.
    mapping(address token => uint256) public unapplied;
    /// @notice Share of what is owed that the Vault can pay, of 1e18.
    mapping(address token => uint256) public ratio;

    mapping(address account => bool) public exited;
    mapping(uint256 word => uint256) internal _refunded;

    /// @notice The account of the LP vault in the engine: no key signs for
    /// it, and what it holds belongs to the accounts that hold its shares.
    address public constant LP_VAULT = address(bytes20("GothamDEX LP vault"));
    /// @notice Whether `openVault` has read the LP vault of the exit state.
    bool public vaultOpened;
    /// @notice Every share of the LP vault in the exit state.
    uint256 public vaultShares;
    /// @notice What the LP vault held of each token, positions closed at
    /// the committed prices; the tokens it held are in `vaultTokens`.
    mapping(uint16 id => uint256) public vaultHolds;
    uint16[] internal _vaultTokens;

    event TokenSet(uint16 indexed id, address token);
    event Begun(uint64 batchId, bytes32 accountsRoot, bytes32 pricesRoot, uint64 depositCount);
    event Sealed();
    event RatioSet(address indexed token, uint256 ratio);
    event Exited(address indexed account);
    event VaultOpened(uint256 shares);
    event Refunded(uint64 indexed index, address indexed account, address token, uint256 amount);

    error ZeroAddress();
    error TokenAlreadySet();
    error LengthMismatch();
    error NotFrozen();
    error BatchesPending();
    error AlreadyBegun();
    error NotBegun();
    error WrongHeader();
    error AlreadySealed();
    error NotSealed();
    error WrongDeposit();
    error TallyNotDone();
    error AlreadyExited();
    error BadLeaf();
    error BadProof();
    error WrongPrice();
    error AlreadyRefunded();
    error DepositWasApplied();
    error UnknownToken();
    error VaultAccount();
    error VaultNotOpened();
    error VaultAlreadyOpened();

    constructor(
        address owner_,
        IBatchManager batchManager_,
        IVault vault_,
        uint16 settlementTokenId_,
        uint16[] memory ids,
        address[] memory tokens
    ) {
        if (address(batchManager_) == address(0) || address(vault_) == address(0)) {
            revert ZeroAddress();
        }
        if (ids.length != tokens.length) revert LengthMismatch();
        _initializeOwner(owner_);
        batchManager = batchManager_;
        vault = vault_;
        settlementTokenId = settlementTokenId_;
        for (uint256 i = 0; i < ids.length; ++i) {
            _setToken(ids[i], tokens[i]);
        }
    }

    /// @notice Names the address of a token the engine has listed since the
    /// deployment. A number, once given, cannot be given to another token.
    function setToken(uint16 id, address token) external onlyOwner {
        _setToken(id, token);
    }

    function _setToken(uint16 id, address token) internal {
        if (token == address(0)) revert ZeroAddress();
        if (tokenOf[id] != address(0)) revert TokenAlreadySet();
        tokenOf[id] = token;
        emit TokenSet(id, token);
    }

    // ------------------------------------------------------------------ steps

    /// @notice Fixes the state exits are paid from: that of the last
    /// finalized batch, once nothing is pending any more.
    /// @param header The header of that batch. Ignored when no batch was
    /// ever finalized: then no account has anything in the state, and every
    /// deposit goes back with `refund`.
    function begin(BatchHeader calldata header) external {
        if (begun) revert AlreadyBegun();
        if (!batchManager.frozen()) revert NotFrozen();
        uint64 last = batchManager.finalizedTip();
        // Batches submitted before the freeze run out their challenge
        // period first: each is then finalized or cancelled.
        if (batchManager.tip() != last) revert BatchesPending();

        begun = true;
        if (last != 0) {
            if (BatchHeaderLib.hash(header) != batchManager.finalizedHeaderHash(last)) {
                revert WrongHeader();
            }
            exitAccountsRoot = header.accountsRoot;
            exitPricesRoot = header.pricesRoot;
            exitDepositCount = header.depositCount;
            uint256 n = header.totalLiabilities.length;
            for (uint256 i = 0; i < n; ++i) {
                address token = header.totalLiabilities[i].token;
                _liabilityTokens.push(token);
                liabilityOf[token] = header.totalLiabilities[i].amount;
            }
        }
        tallied = exitDepositCount;
        emit Begun(last, exitAccountsRoot, exitPricesRoot, exitDepositCount);
    }

    /// @notice Counts the next deposits that the exit state had not applied.
    /// Each is checked against the Vault's own hash of its queue. Called as
    /// often as needed until every deposit is counted.
    function tally(Deposit[] calldata deposits) external {
        if (!begun) revert NotBegun();
        if (sealedForExit) revert AlreadySealed();
        uint64 next = tallied;
        for (uint256 i = 0; i < deposits.length; ++i) {
            Deposit calldata d = deposits[i];
            if (d.index != next || !_isDeposit(d)) revert WrongDeposit();
            unapplied[d.token] += d.amount;
            ++next;
        }
        tallied = next;
    }

    /// @notice Sets the share each token is paid at. The Vault takes no
    /// deposit after the freeze, so the count of deposits is final.
    function seal() external {
        if (!begun) revert NotBegun();
        if (sealedForExit) revert AlreadySealed();
        if (tallied != vault.depositCount()) revert TallyNotDone();
        sealedForExit = true;
        uint256 n = _liabilityTokens.length;
        for (uint256 i = 0; i < n; ++i) {
            address token = _liabilityTokens[i];
            uint256 owed = liabilityOf[token];
            uint256 held = vault.totalDeposited(token);
            uint256 gone = vault.totalWithdrawn(token) + unapplied[token];
            held = held > gone ? held - gone : 0;
            uint256 share = owed == 0 || held >= owed ? ONE : held * ONE / owed;
            ratio[token] = share;
            emit RatioSet(token, share);
        }
        emit Sealed();
    }

    /// @notice Pays an account everything the exit state holds for it, to
    /// the account's own address. Anyone may call for any account.
    /// @param leaf The account's leaf of the state tree, as the engine
    /// stores it.
    /// @param siblings The path of that leaf to `exitAccountsRoot`, from the
    /// leaf up.
    /// @param prices The committed price of the market of each position of
    /// the account, in the order of the positions.
    function exit(
        bytes calldata leaf,
        bytes32[] calldata siblings,
        Price[] calldata prices,
        bytes32[][] calldata priceProofs
    ) external nonReentrant {
        if (!sealedForExit) revert NotSealed();
        if (prices.length != priceProofs.length) revert LengthMismatch();
        if (leaf.length < 20) revert BadLeaf();
        address account = address(bytes20(leaf[:20]));
        if (account == LP_VAULT) revert VaultAccount();
        if (exited[account]) revert AlreadyExited();
        bytes32 key = keccak256(abi.encodePacked(account));
        if (!_inTree(exitAccountsRoot, key, keccak256(leaf), siblings)) revert BadProof();
        exited[account] = true;

        // The leaf, in the engine's encoding (borsh): address; balances as
        // a count and (token u16, amount i128) pairs; nonces as a count and
        // u64 values; cancel epoch u32; positions as a count and (market
        // u32, size i64, cost i128, funding sum i128); shares of the LP
        // vault u128. What follows is not needed.
        (uint256 at, int256 settled) = _payBalances(leaf, account);
        at += 4 + _le(leaf, at, 4) * 8 + 4;
        int256 result;
        (result, at) = _closePositions(leaf, at, prices, priceProofs);
        settled += result;
        if (settled > 0) _pay(tokenOf[settlementTokenId], account, uint256(settled));
        _payShares(account, _le(leaf, at, 16));
        emit Exited(account);
    }

    /// @notice Reads what the LP vault holds in the exit state, so the
    /// accounts that hold its shares can be paid their part by `exit`.
    /// Anyone may call, once.
    /// @param leaf The leaf of the LP vault's account.
    /// @param prices The committed price of the market of each position of
    /// the vault, in the order of the positions.
    function openVault(
        bytes calldata leaf,
        bytes32[] calldata siblings,
        Price[] calldata prices,
        bytes32[][] calldata priceProofs
    ) external {
        if (!sealedForExit) revert NotSealed();
        if (vaultOpened) revert VaultAlreadyOpened();
        if (prices.length != priceProofs.length) revert LengthMismatch();
        if (leaf.length < 20 || address(bytes20(leaf[:20])) != LP_VAULT) revert BadLeaf();
        bytes32 key = keccak256(abi.encodePacked(LP_VAULT));
        if (!_inTree(exitAccountsRoot, key, keccak256(leaf), siblings)) revert BadProof();
        vaultOpened = true;

        (uint256 at, int256 settled) = _vaultBalances(leaf);
        at += 4 + _le(leaf, at, 4) * 8 + 4;
        int256 result;
        (result, at) = _closePositions(leaf, at, prices, priceProofs);
        settled += result;
        if (settled > 0) {
            vaultHolds[settlementTokenId] = uint256(settled);
            _vaultTokens.push(settlementTokenId);
        }
        vaultShares = _le(leaf, at, 16);
        emit VaultOpened(vaultShares);
    }

    /// @dev Records every balance of the vault above zero except that of
    /// the settlement token, which is returned.
    function _vaultBalances(bytes calldata leaf) internal returns (uint256 at, int256 settled) {
        at = 20;
        uint256 n = _le(leaf, at, 4);
        at += 4;
        for (uint256 i = 0; i < n; ++i) {
            uint16 id = uint16(_le(leaf, at, 2));
            int256 amount = _signed(_le(leaf, at + 2, 16), 128);
            at += 18;
            if (id == settlementTokenId) {
                settled = amount;
            } else if (amount > 0) {
                vaultHolds[id] = uint256(amount);
                _vaultTokens.push(id);
            }
        }
    }

    /// @dev Pays the holder of `shares` that part of everything the LP vault
    /// held, rounded down. The engine prices a share with virtual shares
    /// added to both sides; here nothing is left to protect, and the whole
    /// of the vault goes to the real shares.
    function _payShares(address account, uint256 shares) internal {
        if (shares == 0) return;
        if (!vaultOpened) revert VaultNotOpened();
        uint256 all = vaultShares;
        if (all == 0) return;
        if (shares > all) shares = all;
        uint256 n = _vaultTokens.length;
        for (uint256 i = 0; i < n; ++i) {
            uint16 id = _vaultTokens[i];
            // Both factors are below 2^128.
            _pay(tokenOf[id], account, vaultHolds[id] * shares / all);
        }
    }

    /// @dev Pays every balance above zero except that of the settlement
    /// token, which is returned with the position after the balances.
    function _payBalances(bytes calldata leaf, address account)
        internal
        returns (uint256 at, int256 settled)
    {
        at = 20;
        uint256 n = _le(leaf, at, 4);
        at += 4;
        for (uint256 i = 0; i < n; ++i) {
            uint16 id = uint16(_le(leaf, at, 2));
            int256 amount = _signed(_le(leaf, at + 2, 16), 128);
            at += 18;
            if (id == settlementTokenId) {
                settled = amount;
            } else if (amount > 0) {
                _pay(tokenOf[id], account, uint256(amount));
            }
        }
    }

    /// @dev Profit and loss of every position at the committed prices, less
    /// the funding it owes. A position is its market (4 bytes), size (8),
    /// cost (16) and the funding sum it last paid at (16), as the engine
    /// stores it.
    function _closePositions(
        bytes calldata leaf,
        uint256 at,
        Price[] calldata prices,
        bytes32[][] calldata priceProofs
    ) internal view returns (int256 result, uint256 end) {
        uint256 n = _le(leaf, at, 4);
        at += 4;
        if (n != prices.length) revert LengthMismatch();
        for (uint256 i = 0; i < n; ++i) {
            Price calldata p = prices[i];
            if (p.market != uint32(_le(leaf, at, 4))) revert WrongPrice();
            if (!MerkleProofLib.verifyCalldata(priceProofs[i], exitPricesRoot, _priceLeaf(p))) {
                revert WrongPrice();
            }
            result += _positionResult(leaf, at, p);
            at += 44;
        }
        end = at;
    }

    function _priceLeaf(Price calldata p) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(
                PRICE_TAG,
                uint256(p.market),
                uint256(p.price),
                uint256(p.unit),
                p.fundingLong,
                p.fundingShort
            )
        );
    }

    /// @dev What the position at `at` is worth at the price `p`: its value
    /// less its cost and the funding it owes.
    function _positionResult(bytes calldata leaf, uint256 at, Price calldata p)
        internal
        pure
        returns (int256)
    {
        int256 size = _signed(_le(leaf, at + 4, 8), 64);
        int256 cost = _signed(_le(leaf, at + 12, 16), 128);
        int256 paidAt = _signed(_le(leaf, at + 28, 16), 128);
        // Three 64-bit factors: no overflow in 256 bits.
        uint256 magnitude = size < 0 ? uint256(-size) : uint256(size);
        int256 value = int256(uint256(p.price) * magnitude * uint256(p.unit));
        return (size < 0 ? -value : value) - cost - _fundingDue(p, size, paidAt);
    }

    /// @dev Funding a position owes since it last paid, negative when it is
    /// owed: `size × (sum of its side − sum it last paid at)`, rounded up,
    /// as the engine rounds what an account owes.
    function _fundingDue(Price calldata p, int256 size, int256 paidAt)
        internal
        pure
        returns (int256 due)
    {
        int256 scaled = size * ((size > 0 ? p.fundingLong : p.fundingShort) - paidAt);
        due = scaled / FUNDING_SCALE;
        if (scaled % FUNDING_SCALE > 0) ++due;
    }

    /// @notice Sends a deposit that the exit state had not applied back to
    /// the account it was made for, in full.
    /// @dev Only after `seal`: the shares are worked out from what the Vault
    /// holds before any refund has left it.
    function refund(Deposit calldata d) external nonReentrant {
        if (!sealedForExit) revert NotSealed();
        if (d.index < exitDepositCount) revert DepositWasApplied();
        if (!_isDeposit(d)) revert WrongDeposit();
        uint256 word = d.index >> 8;
        uint256 bit = 1 << (d.index & 0xff);
        if (_refunded[word] & bit != 0) revert AlreadyRefunded();
        _refunded[word] |= bit;
        emit Refunded(d.index, d.account, d.token, d.amount);
        vault.payExit(d.token, d.account, d.amount);
    }

    // ------------------------------------------------------------------ views

    /// @notice The engine's numbers of the tokens the LP vault held.
    function vaultTokens() external view returns (uint16[] memory) {
        return _vaultTokens;
    }

    function liabilityTokens() external view returns (address[] memory) {
        return _liabilityTokens;
    }

    function isRefunded(uint64 index) external view returns (bool) {
        return _refunded[index >> 8] & (1 << (index & 0xff)) != 0;
    }

    // -------------------------------------------------------------- internals

    /// @dev Pays `amount` at the share of its token. A token whose address
    /// is not known stops the exit, so nothing is lost: it goes through once
    /// the owner has named the token. A token the exit state names no
    /// liability for has no share and pays nothing; no balance of it can
    /// exist in that state.
    function _pay(address token, address to, uint256 amount) internal {
        if (token == address(0)) revert UnknownToken();
        uint256 paid = amount * ratio[token] / ONE;
        if (paid != 0) vault.payExit(token, to, paid);
    }

    /// @dev Whether `d` is the deposit at its position of the Vault's queue.
    function _isDeposit(Deposit calldata d) internal view returns (bool) {
        bytes32 link = keccak256(
            abi.encode(
                vault.depositHashAt(d.index),
                uint256(d.index),
                d.account,
                d.token,
                uint256(d.amount)
            )
        );
        return d.index < vault.depositCount() && link == vault.depositHashAt(d.index + 1);
    }

    /// @dev Path proof of the state tree (`nomt` with keccak256): the top
    /// bit of a node says whether it is a leaf (1) or an inner node (0).
    function _inTree(bytes32 root, bytes32 key, bytes32 valueHash, bytes32[] calldata siblings)
        internal
        pure
        returns (bool)
    {
        uint256 depth = siblings.length;
        if (depth > 256) return false;
        uint256 node = uint256(keccak256(abi.encodePacked(key, valueHash))) | TOP_BIT;
        for (uint256 i = 0; i < depth; ++i) {
            bool isRight = (uint256(key) >> (256 - depth + i)) & 1 == 1;
            bytes32 parent = isRight
                ? keccak256(abi.encodePacked(siblings[i], node))
                : keccak256(abi.encodePacked(node, siblings[i]));
            node = uint256(parent) & ~TOP_BIT;
        }
        return bytes32(node) == root;
    }

    /// @dev `size` bytes at `at`, little-endian. Reverts past the end.
    function _le(bytes calldata data, uint256 at, uint256 size) internal pure returns (uint256 v) {
        if (at + size > data.length) revert BadLeaf();
        for (uint256 i = 0; i < size; ++i) {
            v |= uint256(uint8(data[at + i])) << (8 * i);
        }
    }

    /// @dev Reads a two's complement number of `bits` bits.
    function _signed(uint256 v, uint256 bits) internal pure returns (int256) {
        return v >> (bits - 1) == 0 ? int256(v) : int256(v) - int256(1 << bits);
    }
}
