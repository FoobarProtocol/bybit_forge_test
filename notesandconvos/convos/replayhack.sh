#!/bin/bash

# --- Configuration ---
RPC_URL="http://127.0.0.1:8545"
FORK_RPC_URL="https://mainnet.gateway.tenderly.co/4g0oXXDsDs0XkXj4zyrw5o"
FORK_TX_HASH="0x46deef0f52e3a983b67abf4714448a41dd7ffd6d32d32da69d62081c68ad7882"
TRACE_FILE="transaction_trace.json"

# Transaction Details
SENDER="0x0fa09c3a328792253f8dee7116848723b72a6d2e"
TARGET_CONTRACT="0x1db92e2eebc8e0c075a02bea49a2935bcd2dfcf4"
TX_VALUE="0"
TX_GAS="173192" # Gas limit used in the original tx
TX_MAX_FEE="9434666719" # maxFeePerGas from original tx (wei)
TX_PRIORITY_FEE="45000000" # maxPriorityFeePerGas from original tx (wei)
TX_NONCE="42" # Nonce from original tx
# Full Calldata from the original transaction
TX_CALLDATA="0x6a76120200000000000000000000000096221423681a6d52e184d440a8efcebb105c7242000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001400000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000b2b2000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001c00000000000000000000000000000000000000000000000000000000000000044a9059cbb000000000000000000000000bdd077f651ebe7f7b3ce16fe5f2b025be296951600000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000c3d0afef78a52fd504479dc2af3dc401334762cbd05609c7ac18db9ec5abf4a07a5cc09fc86efd3489707b89b0c729faed616459189cb50084f208d03b201b001f1f0f62ad358d6b319d3c1221d44456080068fe02ae5b1a39b4afb1e6721ca7f9903ac523a801533f265231cd35fc2dfddc3bd9a9563b51315cf9d5ff23dc6d2c221fdf9e4b878877a8dbeee951a4a31ddbf1d3b71e127d5eda44b4730030114baba52e06dd23da37cd2a07a6e84f9950db867374a0f77558f42adf4409bfd569673c1f0000000000000000000000000000000000000000000000000000000000"

# --- Cleanup Function ---
cleanup() {
  echo "Cleaning up Anvil process (PID: $ANVIL_PID)..."
  # Check if the process exists before trying to kill it
  if ps -p $ANVIL_PID > /dev/null; then
      kill $ANVIL_PID
      wait $ANVIL_PID 2>/dev/null # Wait for it to terminate, suppress errors
  else
      echo "Anvil process $ANVIL_PID already terminated."
  fi
  echo "Cleanup complete."
}

# --- Main Script ---

# Set trap to ensure cleanup on exit or interrupt
trap cleanup EXIT SIGINT SIGTERM

# Start Anvil in the background
echo "Starting Anvil..."
anvil \
  --fork-url "$FORK_RPC_URL" \
  --fork-transaction-hash "$FORK_TX_HASH" \
  --steps-tracing \
  --auto-impersonate \
  --preserve-historical-states \
  --no-mining \
  -vvv & # Added --silent to reduce anvil's own log noise in the script output

ANVIL_PID=$!
echo "Anvil started with PID: $ANVIL_PID"

# Wait for Anvil RPC to be available
echo "Waiting for Anvil RPC at $RPC_URL..."
MAX_WAIT=10 # Max seconds to wait
COUNT=0
while ! cast rpc chainid --rpc-url "$RPC_URL" > /dev/null 2>&1; do
  sleep 1
  COUNT=$((COUNT + 1))
  if [ $COUNT -ge $MAX_WAIT ]; then
    echo "Error: Anvil RPC did not become available after $MAX_WAIT seconds."
    exit 1 # Cleanup will run due to trap
  fi
done
echo "Anvil RPC is ready."

# Send the transaction using cast send
echo "Sending the transaction from $SENDER to $TARGET_CONTRACT..."
TX_OUTPUT=$(cast send \
  --rpc-url "$RPC_URL" \
  --from "$SENDER" \
  --value "$TX_VALUE" \
  --gas "$TX_GAS" \
  --max-fee-per-gas "$TX_MAX_FEE" \
  --max-priority-fee-per-gas "$TX_PRIORITY_FEE" \
  --nonce "$TX_NONCE" \
  "$TARGET_CONTRACT" \
  "$TX_CALLDATA" 2>&1) # Capture stderr too, in case of cast errors

# Check if cast send was successful and extract hash
# Looking for a line containing "transactionHash"
TX_HASH=$(echo "$TX_OUTPUT" | grep 'transactionHash' | awk '{print $2}' | tr -d '"',)

if [[ -z "$TX_HASH" || ! "$TX_HASH" =~ ^0x[0-9a-fA-F]{64}$ ]]; then
    echo "Error: Failed to send transaction or extract hash."
    echo "Cast output:"
    echo "$TX_OUTPUT"
    exit 1 # Cleanup will run
fi
echo "Transaction sent successfully. Local TX Hash: $TX_HASH"

# Mine the block containing the transaction
echo "Mining the block..."
cast rpc --rpc-url "$RPC_URL" evm_mine > /dev/null
if [ $? -ne 0 ]; then
    echo "Error: Failed to mine the block."
    exit 1 # Cleanup will run
fi
echo "Block mined."
sleep 2 # Give anvil a moment to process the block fully

# Fetch the transaction trace
echo "Fetching trace for transaction $TX_HASH..."
cast rpc --rpc-url "$RPC_URL" debug_traceTransaction "$TX_HASH" > "$TRACE_FILE"

if [ $? -ne 0 ]; then
    echo "Error: Failed to fetch trace for $TX_HASH"
    exit 1 # Cleanup will run
else
    # Check if trace file is empty or contains an error message from anvil
    if [ ! -s "$TRACE_FILE" ] || grep -q -i "error" "$TRACE_FILE"; then
        echo "Warning: Trace file might be empty or contain an error."
        cat "$TRACE_FILE"
    else
       echo "Transaction trace saved to $TRACE_FILE"
    fi
fi

echo "Script finished."

# Cleanup will automatically run here because of the trap

exit 0
