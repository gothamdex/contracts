// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Ownable} from "solady/auth/Ownable.sol";

/// @notice The list of markets and their parameters. The engine reads it
/// from L1 and applies a change from the epoch after the one it was made in.
///
/// On the testnet the owner is the admin multisig. Whoever the owner is,
/// every parameter has a hard limit in this contract that no owner can pass:
/// leverage, margin, price band, fees.
contract MarketRegistry is Ownable {
    enum Group {
        Main,
        Alpha
    }
    enum Kind {
        Perp,
        Spot
    }
    /// Open: every order. ReduceOnly: orders that reduce a position.
    /// Settled: closed for good, positions settled at the final price.
    enum Status {
        None,
        Open,
        ReduceOnly,
        Settled
    }
    enum OracleType {
        Pyth,
        Twap,
        Deployer
    }
    enum MarginMode {
        Cross,
        Isolated
    }

    /// @notice What a market is. Fixed when it is listed.
    struct Identity {
        Group group;
        Kind kind;
        OracleType oracleType;
        MarginMode marginMode;
        // Pyth price feed of the market.
        bytes32 feedId;
        // One tick is 10^tickExponent USD.
        int8 tickExponent;
        // Value of one tick times one lot, in the smallest unit of the
        // settlement token.
        uint64 unit;
        // Spot only: the token traded. Zero for a perp.
        address baseToken;
        string name;
    }

    /// @notice What the owner may change, within the limits below.
    struct Parameters {
        uint64 minQty;
        uint64 maxQty;
        uint128 minNotional;
        // Orders further than this from the reference price are refused.
        uint16 bandBps;
        uint16 initialMarginBps;
        uint16 maintenanceMarginBps;
        uint32 takerFeePpm;
        uint32 makerFeePpm;
        // Largest open interest, in lots. Zero: no cap.
        uint128 openInterestCap;
        // Shard that matches the market.
        uint16 shard;
    }

    struct Market {
        Identity identity;
        Parameters parameters;
        Status status;
        uint64 listedAt;
    }

    /// @notice 50x: no market can ask for less initial margin than this.
    uint16 public constant MIN_INITIAL_MARGIN_BPS = 200;
    /// @notice An alpha market cannot go above 5x.
    uint16 public constant MIN_INITIAL_MARGIN_BPS_ALPHA = 2000;
    uint16 public constant MIN_MAINTENANCE_MARGIN_BPS = 50;
    uint16 public constant MAX_BAND_BPS = 2000;
    /// @notice 0.1%.
    uint32 public constant MAX_TAKER_FEE_PPM = 1000;
    int8 public constant MIN_TICK_EXPONENT = -12;
    int8 public constant MAX_TICK_EXPONENT = 6;
    uint256 public constant MAX_NAME_LENGTH = 32;

    /// @notice Raised by every change, so a reader can tell it has seen all.
    uint64 public version;

    mapping(uint32 id => Market) internal _markets;
    uint32[] internal _ids;

    event Listed(uint32 indexed id, Identity identity, Parameters parameters, uint64 version);
    event ParametersChanged(uint32 indexed id, Parameters parameters, uint64 version);
    event StatusChanged(uint32 indexed id, Status status, uint64 version);

    error ZeroId();
    error AlreadyListed();
    error NotListed();
    error BadName();
    error BadUnit();
    error BadTickExponent();
    error BadBaseToken();
    error PerpAlphaNotEnabled();
    error AlphaMustBeIsolated();
    error BadSizes();
    error BadBand();
    error BadMargin();
    error BadFees();
    error BadStatus();

    constructor(address owner_) {
        _initializeOwner(owner_);
    }

    /// @notice Lists a market. It opens at once.
    function list(uint32 id, Identity calldata identity, Parameters calldata parameters)
        external
        onlyOwner
    {
        if (id == 0) revert ZeroId();
        if (_markets[id].status != Status.None) revert AlreadyListed();
        uint256 nameLength = bytes(identity.name).length;
        if (nameLength == 0 || nameLength > MAX_NAME_LENGTH) revert BadName();
        if (identity.unit == 0) revert BadUnit();
        if (identity.tickExponent < MIN_TICK_EXPONENT || identity.tickExponent > MAX_TICK_EXPONENT)
        {
            revert BadTickExponent();
        }
        if ((identity.kind == Kind.Spot) != (identity.baseToken != address(0))) {
            revert BadBaseToken();
        }
        if (identity.group == Group.Alpha) {
            // Perps of the alpha group come with a later engine version.
            if (identity.kind == Kind.Perp) revert PerpAlphaNotEnabled();
            if (identity.marginMode != MarginMode.Isolated) revert AlphaMustBeIsolated();
        }
        _check(identity.group, identity.kind, parameters);

        _markets[id] = Market({
            identity: identity,
            parameters: parameters,
            status: Status.Open,
            listedAt: uint64(block.timestamp)
        });
        _ids.push(id);
        uint64 v = ++version;
        emit Listed(id, identity, parameters, v);
    }

    function setParameters(uint32 id, Parameters calldata parameters) external onlyOwner {
        Market storage m = _markets[id];
        if (m.status == Status.None) revert NotListed();
        if (m.status == Status.Settled) revert BadStatus();
        _check(m.identity.group, m.identity.kind, parameters);
        m.parameters = parameters;
        uint64 v = ++version;
        emit ParametersChanged(id, parameters, v);
    }

    /// @notice Moves a market between open and reduce-only, or settles it.
    /// A settled market never opens again.
    function setStatus(uint32 id, Status status) external onlyOwner {
        Market storage m = _markets[id];
        if (m.status == Status.None) revert NotListed();
        if (status == Status.None || status == m.status || m.status == Status.Settled) {
            revert BadStatus();
        }
        m.status = status;
        uint64 v = ++version;
        emit StatusChanged(id, status, v);
    }

    /// @dev The limits no owner can pass.
    function _check(Group group, Kind kind, Parameters calldata p) internal pure {
        if (p.minQty == 0 || p.maxQty < p.minQty) revert BadSizes();
        if (p.bandBps == 0 || p.bandBps > MAX_BAND_BPS) revert BadBand();
        if (p.takerFeePpm > MAX_TAKER_FEE_PPM || p.makerFeePpm > p.takerFeePpm) revert BadFees();
        if (kind == Kind.Perp) {
            uint16 floor =
                group == Group.Alpha ? MIN_INITIAL_MARGIN_BPS_ALPHA : MIN_INITIAL_MARGIN_BPS;
            if (p.initialMarginBps < floor || p.initialMarginBps > 10_000) revert BadMargin();
            if (
                p.maintenanceMarginBps < MIN_MAINTENANCE_MARGIN_BPS
                    || p.maintenanceMarginBps >= p.initialMarginBps
            ) revert BadMargin();
        } else if (p.initialMarginBps != 0 || p.maintenanceMarginBps != 0) {
            // Spot trades are paid in full: there is no margin to set.
            revert BadMargin();
        }
    }

    function count() external view returns (uint256) {
        return _ids.length;
    }

    function ids() external view returns (uint32[] memory) {
        return _ids;
    }

    function market(uint32 id) external view returns (Market memory) {
        if (_markets[id].status == Status.None) revert NotListed();
        return _markets[id];
    }
}
