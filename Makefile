# One command for each network. The addresses are written to
# deployments/<network>.json.

.PHONY: deploy-anvil deploy-sepolia

# A local chain: start `anvil` first. Its first account is unlocked, so no
# key is needed.
ANVIL_RPC_URL ?= http://127.0.0.1:8545
ANVIL_SENDER ?= 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266

deploy-anvil:
	forge script script/DeployMocks.s.sol --rpc-url $(ANVIL_RPC_URL) --broadcast --unlocked --sender $(ANVIL_SENDER)
	forge script script/Deploy.s.sol --rpc-url $(ANVIL_RPC_URL) --broadcast --unlocked --sender $(ANVIL_SENDER)

# Sepolia: the key is read from a Foundry keystore (`cast wallet import`),
# never from a file in this repository or from the command line.
# The genesis state root is the one the node prints for its genesis file.
# Usage: make deploy-sepolia SEPOLIA_RPC_URL=https://... ACCOUNT=<keystore name> GENESIS_STATE_ROOT=0x...
deploy-sepolia:
	@test -n "$(SEPOLIA_RPC_URL)" || (echo "set SEPOLIA_RPC_URL" && exit 1)
	@test -n "$(GENESIS_STATE_ROOT)" || (echo "set GENESIS_STATE_ROOT" && exit 1)
	@test -n "$(ACCOUNT)" || (echo "set ACCOUNT to the name of a Foundry keystore" && exit 1)
	forge script script/DeployMocks.s.sol --rpc-url $(SEPOLIA_RPC_URL) --broadcast --account $(ACCOUNT)
	GENESIS_STATE_ROOT=$(GENESIS_STATE_ROOT) forge script script/Deploy.s.sol --rpc-url $(SEPOLIA_RPC_URL) --broadcast --account $(ACCOUNT)
