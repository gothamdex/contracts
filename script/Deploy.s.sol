// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Script} from "forge-std/Script.sol";
import {Ownable} from "solady/auth/Ownable.sol";
import {BLS} from "solady/utils/ext/ithaca/BLS.sol";
import {AccessNodeRegistry} from "../src/AccessNodeRegistry.sol";
import {BatchManager} from "../src/BatchManager.sol";
import {EscapeHatch} from "../src/EscapeHatch.sol";
import {ForcedQueue} from "../src/ForcedQueue.sol";
import {FraudProofs} from "../src/FraudProofs.sol";
import {IBatchManager} from "../src/interfaces/IBatchManager.sol";
import {IForcedQueue} from "../src/interfaces/IForcedQueue.sol";
import {IVault} from "../src/interfaces/IVault.sol";
import {MarketRegistry} from "../src/MarketRegistry.sol";
import {ValidatorRegistry} from "../src/ValidatorRegistry.sol";
import {Vault} from "../src/Vault.sol";

/// @title Deploy
/// @notice Deploys the exchange contracts, wires them together and writes
///         their addresses under the key `core` of
///         `deployments/<network>.json`, the file the node and the app read.
/// @dev Run after `DeployMocks` on a test network: the tokens are read from
///      the same file unless the environment names others. Settings come
///      from the environment; every one has a default except the genesis
///      state root away from a local chain.
contract Deploy is Script {
    struct Core {
        address vault;
        address validatorRegistry;
        address batchManager;
        address forcedQueue;
        address escapeHatch;
        address marketRegistry;
        address accessNodeRegistry;
        address fraudProofs;
    }

    struct Settings {
        address owner;
        address guardian;
        address treasury;
        address stakeToken;
        address usdc;
        address usdt;
        uint128 minStake;
        uint64 exitDelay;
        uint64 challengePeriod;
        uint64 maxDepositDelay;
        uint64 forcedDeadline;
        uint256 forcedFee;
        uint256 accessNodeFee;
        uint256 fraudPenalty;
        bytes32 genesisStateRoot;
    }

    error NotForMainnet();
    error GenesisStateRootMissing();
    error TokensMissing();

    function run() external returns (Core memory core) {
        vm.startBroadcast();
        (, address deployer,) = vm.readCallers();
        Settings memory settings = read(deployer);
        core = deploy(settings, deployer);
        vm.stopBroadcast();
        write(core, settings, path());
    }

    /// @notice The settings, from the environment and the deployments file.
    function read(address deployer) public view returns (Settings memory s) {
        s.owner = vm.envOr("OWNER", deployer);
        s.guardian = vm.envOr("GUARDIAN", s.owner);
        s.treasury = vm.envOr("TREASURY", s.owner);
        s.usdc = vm.envOr("USDC", address(0));
        s.usdt = vm.envOr("USDT", address(0));
        if (s.usdc == address(0) || s.usdt == address(0)) {
            string memory file = path();
            if (!vm.exists(file)) revert TokensMissing();
            string memory json = vm.readFile(file);
            if (s.usdc == address(0)) s.usdc = vm.parseJsonAddress(json, ".mocks.usdc");
            if (s.usdt == address(0)) s.usdt = vm.parseJsonAddress(json, ".mocks.usdt");
        }
        s.stakeToken = vm.envOr("STAKE_TOKEN", s.usdc);
        s.minStake = uint128(vm.envOr("MIN_STAKE", uint256(1_000e6)));
        s.exitDelay = uint64(vm.envOr("EXIT_DELAY", uint256(7 days)));
        s.challengePeriod = uint64(vm.envOr("CHALLENGE_PERIOD", uint256(1 days)));
        s.maxDepositDelay = uint64(vm.envOr("MAX_DEPOSIT_DELAY", uint256(1 hours)));
        s.forcedDeadline = uint64(vm.envOr("FORCED_DEADLINE", uint256(24 hours)));
        s.forcedFee = vm.envOr("FORCED_FEE", uint256(0.001 ether));
        s.accessNodeFee = vm.envOr("ACCESS_NODE_FEE", uint256(0.03 ether));
        // What each signer of a batch proved wrong loses: by default the
        // whole minimum stake.
        s.fraudPenalty = vm.envOr("FRAUD_PENALTY", uint256(s.minStake));
        s.genesisStateRoot = vm.envOr("GENESIS_STATE_ROOT", bytes32(0));
        // The root every node starts from. Only a local chain may run
        // without it, for work on the contracts alone.
        if (s.genesisStateRoot == bytes32(0) && block.chainid != 31337) {
            revert GenesisStateRootMissing();
        }
    }

    /// @notice Deploys and wires the contracts. Refuses to run on
    ///         Ethereum mainnet: that deployment gets its own reviewed script.
    /// @dev The deployer owns the Vault, the BatchManager and the
    ///      ValidatorRegistry while it wires them, then hands them to
    ///      `settings.owner`.
    function deploy(Settings memory s, address deployer) public returns (Core memory core) {
        if (block.chainid == 1) revert NotForMainnet();

        Vault vault = new Vault(deployer);
        ValidatorRegistry registry = new ValidatorRegistry(
            deployer, s.stakeToken, s.minStake, s.exitDelay, s.treasury, negG1()
        );
        BatchManager manager = new BatchManager(
            deployer,
            registry,
            IVault(address(vault)),
            s.challengePeriod,
            s.maxDepositDelay,
            s.genesisStateRoot
        );
        ForcedQueue queue = new ForcedQueue(
            s.owner, IBatchManager(address(manager)), s.forcedDeadline, s.forcedFee, s.treasury
        );

        // The engine numbers the tokens: 0 is USDC, the token perps are
        // settled in, and 1 is USDT, as in the genesis file.
        uint16[] memory ids = new uint16[](2);
        address[] memory tokens = new address[](2);
        (ids[0], tokens[0]) = (0, s.usdc);
        (ids[1], tokens[1]) = (1, s.usdt);
        EscapeHatch hatch = new EscapeHatch(
            s.owner, IBatchManager(address(manager)), IVault(address(vault)), 0, ids, tokens
        );
        MarketRegistry markets = new MarketRegistry(s.owner);
        AccessNodeRegistry accessNodes =
            new AccessNodeRegistry(s.owner, s.accessNodeFee, s.treasury);

        vault.setBatchManager(address(manager));
        vault.setEscapeHatch(address(hatch));
        vault.setTokenAllowed(s.usdc, true);
        vault.setTokenAllowed(s.usdt, true);
        vault.setGuardian(s.guardian);
        manager.setForcedQueue(IForcedQueue(address(queue)));
        address proofs = _fraudProofs(manager, registry, s);
        if (s.owner != deployer) {
            Ownable(address(registry)).transferOwnership(s.owner);
            Ownable(address(vault)).transferOwnership(s.owner);
            Ownable(address(manager)).transferOwnership(s.owner);
        }

        core = Core({
            vault: address(vault),
            validatorRegistry: address(registry),
            batchManager: address(manager),
            forcedQueue: address(queue),
            escapeHatch: address(hatch),
            marketRegistry: address(markets),
            accessNodeRegistry: address(accessNodes),
            fraudProofs: proofs
        });
    }

    /// @dev The fraud proofs cancel batches and take stake, so they are the
    ///      disputer of the BatchManager and the slasher of the registry.
    function _fraudProofs(BatchManager manager, ValidatorRegistry registry, Settings memory s)
        internal
        returns (address)
    {
        FraudProofs proofs = new FraudProofs(manager, registry, s.fraudPenalty);
        manager.setDisputer(address(proofs));
        registry.setParameters(s.minStake, s.exitDelay, address(proofs), s.treasury);
        return address(proofs);
    }

    /// @notice The negated generator of G1 in EIP-2537 encoding: the same
    ///         bytes as `negG1Generator` in `test/vectors/bls_cert.json`.
    function negG1() public pure returns (BLS.G1Point memory) {
        return BLS.G1Point({
            x_a: 0x0000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0f,
            x_b: 0xc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb,
            y_a: 0x00000000000000000000000000000000114d1d6855d545a8aa7d76c8cf2e21f2,
            y_b: 0x67816aef1db507c96655b9d5caac42364e6f38ba0ecb751bad54dcd6b939c2ca
        });
    }

    /// @notice `deployments/<network>.json` for the chain the script runs on.
    function path() public view returns (string memory) {
        return string.concat("deployments/", network(block.chainid), ".json");
    }

    /// @notice The name of a chain in the file names, or its number.
    function network(uint256 chainId) public pure returns (string memory) {
        if (chainId == 31337) return "anvil";
        if (chainId == 11155111) return "sepolia";
        if (chainId == 560048) return "hoodi";
        return vm.toString(chainId);
    }

    /// @notice Writes the addresses and the settings they were deployed with
    ///         under the key `core` of the file. Other keys are kept.
    function write(Core memory core, Settings memory s, string memory file) public {
        string memory inner = "core";
        vm.serializeAddress(inner, "vault", core.vault);
        vm.serializeAddress(inner, "validatorRegistry", core.validatorRegistry);
        vm.serializeAddress(inner, "batchManager", core.batchManager);
        vm.serializeAddress(inner, "forcedQueue", core.forcedQueue);
        vm.serializeAddress(inner, "escapeHatch", core.escapeHatch);
        vm.serializeAddress(inner, "marketRegistry", core.marketRegistry);
        vm.serializeAddress(inner, "accessNodeRegistry", core.accessNodeRegistry);
        vm.serializeAddress(inner, "fraudProofs", core.fraudProofs);
        vm.serializeAddress(inner, "owner", s.owner);
        vm.serializeAddress(inner, "guardian", s.guardian);
        vm.serializeAddress(inner, "stakeToken", s.stakeToken);
        vm.serializeAddress(inner, "usdc", s.usdc);
        vm.serializeAddress(inner, "usdt", s.usdt);
        vm.serializeUint(inner, "challengePeriod", s.challengePeriod);
        vm.serializeUint(inner, "maxDepositDelay", s.maxDepositDelay);
        vm.serializeUint(inner, "forcedDeadline", s.forcedDeadline);
        vm.serializeUint(inner, "forcedFee", s.forcedFee);
        vm.serializeUint(inner, "fraudPenalty", s.fraudPenalty);
        vm.serializeUint(inner, "deployBlock", block.number);
        string memory coreJson = vm.serializeBytes32(inner, "genesisStateRoot", s.genesisStateRoot);
        if (vm.exists(file)) {
            vm.writeJson(vm.toString(block.chainid), file, ".chainId");
            vm.writeJson(coreJson, file, ".core");
        } else {
            string memory outer = "deployment";
            vm.serializeUint(outer, "chainId", block.chainid);
            vm.writeJson(vm.serializeString(outer, "core", coreJson), file);
        }
    }
}
