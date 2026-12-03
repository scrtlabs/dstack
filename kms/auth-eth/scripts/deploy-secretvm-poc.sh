#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Deploy the Nebius PoC contracts:
#   1. DstackKms (UUPS proxy, owner = deployer) - the KMS contract the PoC KMS
#      reads (KMS_CONTRACT_ADDR) and authorizes itself against;
#   2. SecretVmAppPolicy (owner = deployer) - one app's policy; its address is
#      the app id;
#   3. DstackKms.registerApp(policy).
#
#   PRIVATE_KEY=0x... RPC_URL=https://sepolia.base.org \
#     scripts/deploy-secretvm-poc.sh [out.json]
#
# Flags of the new policy: requireTcbUpToDate only (CPU phase). Change them
# later with setFlags. Writes the addresses to out.json
# (default deployments/<chainId>.json).
set -euo pipefail
cd "$(dirname "$0")/.."

: "${PRIVATE_KEY:?set PRIVATE_KEY}"
: "${RPC_URL:?set RPC_URL}"
export PRIVATE_KEY RPC_URL

chain_id=$(cast chain-id --rpc-url "$RPC_URL")
deployer=$(cast wallet address --private-key "$PRIVATE_KEY")
out=${1:-deployments/$chain_id.json}
echo "chain $chain_id, deployer $deployer, balance $(cast balance "$deployer" --ether --rpc-url "$RPC_URL") ETH"

# 1. DstackKms behind a UUPS proxy (the deploy task asks for confirmation).
npx hardhat compile --quiet
kms_log=$(printf 'y\n' | npx hardhat kms:deploy --network custom 2>&1) || { echo "$kms_log"; exit 1; }
kms=$(echo "$kms_log" | sed -n 's/^DstackKms Proxy deployed to: *\(0x[0-9a-fA-F]\{40\}\).*/\1/p' | tail -1)
[ -n "$kms" ] || { echo "$kms_log"; echo "no DstackKms address in the output"; exit 1; }
kms_tx=$(echo "$kms_log" | sed -n 's/^Transaction hash: *\(0x[0-9a-fA-F]\{64\}\).*/\1/p' | tail -1)
kms_block=$(cast receipt "$kms_tx" blockNumber --rpc-url "$RPC_URL")
echo "DstackKms proxy: $kms (block $kms_block)"

# 2. SecretVmAppPolicy(owner, Flags{requireTcbUpToDate, enforceHostPlatform,
#    enforceHostAllowlist, requireGpu, enforceGpuHostAllowlist}).
created=$(forge create contracts/SecretVmAppPolicy.sol:SecretVmAppPolicy \
  --rpc-url "$RPC_URL" --private-key "$PRIVATE_KEY" --broadcast --json \
  --constructor-args "$deployer" "(true,false,false,false,false)")
policy=$(echo "$created" | jq -r .deployedTo)
# The engine replays the policy events from here (SECRETVM_POLICY_LOGS_FROM_BLOCK);
# the constructor already emits FlagsChanged, so this block must not be skipped.
policy_block=$(cast receipt "$(echo "$created" | jq -r .transactionHash)" blockNumber --rpc-url "$RPC_URL")
echo "SecretVmAppPolicy: $policy (block $policy_block)"

# 3. Register the policy as an app in DstackKms.
cast send "$kms" "registerApp(address)" "$policy" \
  --rpc-url "$RPC_URL" --private-key "$PRIVATE_KEY" >/dev/null
[ "$(cast call "$kms" "registeredApps(address)(bool)" "$policy" --rpc-url "$RPC_URL")" = true ]
echo "registered"

mkdir -p "$(dirname "$out")"
jq -n --arg chain "$chain_id" --arg kms "$kms" --arg policy "$policy" --arg owner "$deployer" \
  --arg kb "$kms_block" --arg pb "$policy_block" '{chainId: ($chain|tonumber), dstackKms: $kms,
  dstackKmsBlock: ($kb|tonumber), secretVmAppPolicy: $policy, secretVmAppPolicyBlock: ($pb|tonumber),
  owner: $owner}' > "$out"
echo "wrote $out"
