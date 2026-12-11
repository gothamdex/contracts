// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {MerkleProofLib} from "solady/utils/MerkleProofLib.sol";

import {BatchManager} from "./BatchManager.sol";
import {ValidatorRegistry} from "./ValidatorRegistry.sol";
import {BatchHeader, BatchHeaderLib} from "./libraries/BatchHeaderLib.sol";

/// @title FraudProofs
/// @notice Proves a batch header wrong from what the header itself commits
/// to, without running the engine. A proof that holds cancels the batch and
/// every later one, and takes stake from each validator that signed it.
///
/// Every step of a batch adds one item to `dataRoot` and one to
/// `eventsRoot` (see `spec/batch.md` of the validator-node repository):
///
///   dataItem   = keccak256(abi.encode(DATA_ITEM_TAG,   inputHash,   messagesRoot))
///   eventsItem = keccak256(abi.encode(EVENTS_ITEM_TAG, resultsHash, fillsRoot))
///   root'      = keccak256(root ‖ item)
///
/// `messagesRoot` holds one leaf for each message of the step, with what the
/// engine decided for it; `fillsRoot` one leaf for each fill. Three kinds of
/// wrong header are proved from these leaves:
///
/// - a message was accepted though its signature does not verify;
/// - an order was accepted with a nonce an earlier order already spent;
/// - an order was filled at a price beyond its limit.
///
/// A proof is checked in the call that brings it, so there is no bond and
/// no waiting. Anyone may bring one.
///
/// What this does not cover: a header whose leaves do not describe the
/// messages truthfully. That is for whoever replays the batch from its data.
contract FraudProofs {
    /// @notice One message of a micro-batch, as the batch commits to it.
    struct Message {
        uint64 step;
        uint16 shard;
        // Position in the micro-batch.
        uint32 place;
        // 0 order, 1 cancel, 2 cancel-all, 3 withdraw, 4 set referrer,
        // 5 set referral split, 6 stop, 7 LP deposit, 8 LP withdraw.
        uint8 kind;
        // Whether the engine took the message.
        bool accepted;
        uint8 auth;
        uint8 sigScheme;
        address account;
        address signer;
        uint64 nonce;
        // Orders only; otherwise zero.
        uint32 market;
        bool isBuy;
        uint64 price;
        // The EIP-712 hash the signer signs.
        bytes32 digest;
        bytes32 signatureHash;
    }

    /// @notice One fill, as the batch commits to it. `account`, `market`
    /// and `nonce` name the order that was filled.
    struct Fill {
        uint64 step;
        uint16 shard;
        address account;
        uint32 market;
        uint64 nonce;
        bool isBuy;
        uint64 price;
        uint64 qty;
    }

    /// @notice Where a leaf sits under `dataRoot` or `eventsRoot`.
    struct Path {
        // The chain before the step of the leaf; zero for the first step.
        bytes32 before;
        // `inputHash` or `resultsHash` of the step.
        bytes32 other;
        // Root of the leaves of the step.
        bytes32 root;
        // Proof of the leaf under `root`.
        bytes32[] proof;
        // Items of the later steps of the batch, in order.
        bytes32[] later;
    }

    enum Kind {
        BadSignature,
        NonceReuse,
        PriceBeyondLimit
    }

    bytes32 internal constant MESSAGE_TAG = keccak256("GothamDEX message leaf v0");
    bytes32 internal constant FILL_TAG = keccak256("GothamDEX fill leaf v0");
    bytes32 internal constant DATA_ITEM_TAG = keccak256("GothamDEX data item v0");
    bytes32 internal constant EVENTS_ITEM_TAG = keccak256("GothamDEX events item v0");

    uint8 internal constant KIND_ORDER = 0;
    /// @dev A stop: an order that waits for the mark price. Its price is the
    /// limit of the order it becomes, which keeps its nonce.
    uint8 internal constant KIND_STOP = 6;
    /// @dev Nonces from here up belong to the orders the engine makes
    /// itself, which no message leaf describes.
    uint64 internal constant ENGINE_NONCES = 1 << 63;
    /// @dev Half the order of secp256k1: the engine takes only the lower `s`.
    uint256 internal constant HALF_N =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    BatchManager public immutable batchManager;
    ValidatorRegistry public immutable registry;
    /// @notice Stake taken from each validator that signed a batch proved
    /// wrong. More than a validator has takes all it has.
    uint256 public immutable penalty;

    event FraudProven(
        uint64 indexed batchId, Kind indexed kind, address indexed challenger, uint256 slashed
    );

    error UnknownHeader();
    error WrongSigners();
    error NotInBatch();
    error NotAccepted();
    error WrongSignatureBytes();
    error SignatureHolds();
    error NotAnOrder();
    error SameMessage();
    error DifferentOrder();
    error WrongOrderOfBatches();
    error EngineOrder();
    error PriceWithinLimit();

    constructor(BatchManager batchManager_, ValidatorRegistry registry_, uint256 penalty_) {
        batchManager = batchManager_;
        registry = registry_;
        penalty = penalty_;
    }

    // ----------------------------------------------------------------- proofs

    /// @notice A message was accepted though its signature does not pass the
    /// engine's rules: signed by the account itself with ECDSA, 65 bytes,
    /// `v` 27 or 28, the lower `s`, and recovering to the signer.
    /// @param signers Bitmap of the certificate the header was submitted with.
    /// @param signature The signature bytes the leaf names by hash.
    function proveBadSignature(
        BatchHeader calldata header,
        bytes calldata signers,
        Message calldata message,
        Path calldata path,
        bytes calldata signature
    ) external {
        _checkHeader(header);
        _checkMessage(header, message, path);
        if (!message.accepted) revert NotAccepted();
        if (keccak256(signature) != message.signatureHash) revert WrongSignatureBytes();
        if (_signatureHolds(message, signature)) revert SignatureHolds();
        _punish(header, signers, Kind.BadSignature);
    }

    /// @notice Two orders were accepted with the same account and nonce.
    /// The batch of the second is the one proved wrong; `first` is the same
    /// batch or an earlier one, final or not.
    /// @param signers Bitmap of the certificate `second` was submitted with.
    function proveNonceReuse(
        BatchHeader calldata first,
        Message calldata a,
        Path calldata pathA,
        BatchHeader calldata second,
        bytes calldata signers,
        Message calldata b,
        Path calldata pathB
    ) external {
        if (first.batchId > second.batchId) revert WrongOrderOfBatches();
        _checkHeader(first);
        _checkHeader(second);
        _checkMessage(first, a, pathA);
        _checkMessage(second, b, pathB);
        if (!a.accepted || !b.accepted) revert NotAccepted();
        if (!_placesOrder(a.kind) || !_placesOrder(b.kind)) revert NotAnOrder();
        if (a.step == b.step && a.shard == b.shard && a.place == b.place) revert SameMessage();
        if (a.account != b.account || a.nonce != b.nonce) revert DifferentOrder();
        _punish(second, signers, Kind.NonceReuse);
    }

    /// @notice An order was filled at a price beyond its limit: a buy above
    /// it, a sell below it. The batch of the fill is the one proved wrong;
    /// the order is in the same batch or an earlier one, final or not.
    /// @param signers Bitmap of the certificate `fillHeader` was submitted with.
    function provePriceBeyondLimit(
        BatchHeader calldata orderHeader,
        Message calldata order,
        Path calldata orderPath,
        BatchHeader calldata fillHeader,
        bytes calldata signers,
        Fill calldata fill,
        Path calldata fillPath
    ) external {
        if (orderHeader.batchId > fillHeader.batchId) {
            revert WrongOrderOfBatches();
        }
        _checkHeader(orderHeader);
        _checkHeader(fillHeader);
        _checkMessage(orderHeader, order, orderPath);
        bytes32 leaf = keccak256(abi.encode(FILL_TAG, fill));
        if (_root(leaf, EVENTS_ITEM_TAG, fillPath) != fillHeader.eventsRoot) revert NotInBatch();
        if (!order.accepted) revert NotAccepted();
        if (!_placesOrder(order.kind)) revert NotAnOrder();
        if (order.nonce >= ENGINE_NONCES) revert EngineOrder();
        if (
            order.account != fill.account || order.nonce != fill.nonce
                || order.market != fill.market
        ) revert DifferentOrder();
        if (order.isBuy ? fill.price <= order.price : fill.price >= order.price) {
            revert PriceWithinLimit();
        }
        _punish(fillHeader, signers, Kind.PriceBeyondLimit);
    }

    // ------------------------------------------------------------------ views

    /// @notice The leaf of a message, as the engine hashes it.
    function messageLeaf(Message calldata message) external pure returns (bytes32) {
        return keccak256(abi.encode(MESSAGE_TAG, message));
    }

    /// @notice The leaf of a fill, as the engine hashes it.
    function fillLeaf(Fill calldata fill) external pure returns (bytes32) {
        return keccak256(abi.encode(FILL_TAG, fill));
    }

    // --------------------------------------------------------------- internal

    /// @dev The header is one the batch manager holds: submitted, and not
    /// cancelled since.
    function _checkHeader(BatchHeader calldata header) internal view {
        if (batchManager.batch(header.batchId).headerHash != BatchHeaderLib.hash(header)) {
            revert UnknownHeader();
        }
    }

    function _checkMessage(
        BatchHeader calldata header,
        Message calldata message,
        Path calldata path
    ) internal pure {
        bytes32 leaf = keccak256(abi.encode(MESSAGE_TAG, message));
        if (_root(leaf, DATA_ITEM_TAG, path) != header.dataRoot) revert NotInBatch();
    }

    /// @dev The chain a header would carry if `leaf` is where `path` says.
    /// A leaf hashes more words than an item, a link or a node of the tree,
    /// so only a real leaf reaches the root of a header.
    function _root(bytes32 leaf, bytes32 tag, Path calldata path)
        internal
        pure
        returns (bytes32 root)
    {
        if (!MerkleProofLib.verifyCalldata(path.proof, path.root, leaf)) revert NotInBatch();
        root = keccak256(abi.encode(path.before, keccak256(abi.encode(tag, path.other, path.root))));
        uint256 n = path.later.length;
        for (uint256 i = 0; i < n; ++i) {
            root = keccak256(abi.encode(root, path.later[i]));
        }
    }

    /// @dev The rules of `auth::verify` in the engine. The precompile
    /// returns zero for a signature it cannot recover from.
    function _signatureHolds(Message calldata message, bytes calldata signature)
        internal
        pure
        returns (bool)
    {
        if (message.auth != 0 || message.sigScheme != 0) return false;
        if (message.signer != message.account) return false;
        if (signature.length != 65) return false;
        bytes32 r = bytes32(signature[0:32]);
        bytes32 s = bytes32(signature[32:64]);
        uint8 v = uint8(signature[64]);
        if (v != 27 && v != 28) return false;
        if (uint256(s) > HALF_N) return false;
        address recovered = ecrecover(message.digest, v, r, s);
        return recovered != address(0) && recovered == message.signer;
    }

    /// @dev Whether a message of this kind puts an order in a book, at once
    /// or when the mark price reaches it.
    function _placesOrder(uint8 kind) internal pure returns (bool) {
        return kind == KIND_ORDER || kind == KIND_STOP;
    }

    /// @dev Cancels the batch and every later one, then takes the penalty
    /// from each member of the committee whose bit is set in the bitmap the
    /// batch was submitted with.
    function _punish(BatchHeader calldata header, bytes calldata signers, Kind kind) internal {
        if (keccak256(signers) != batchManager.batch(header.batchId).signersHash) {
            revert WrongSigners();
        }
        batchManager.cancelFrom(header.batchId);
        uint32[] memory members = registry.committeeMembers(header.epoch);
        uint256 n = members.length;
        uint256 slashed;
        for (uint256 i = 0; i < n; ++i) {
            if ((i >> 3) < signers.length && (uint8(signers[i >> 3]) >> (i & 7)) & 1 == 1) {
                registry.slash(members[i], penalty);
                ++slashed;
            }
        }
        emit FraudProven(header.batchId, kind, msg.sender, slashed);
    }
}
