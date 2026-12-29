#!/bin/bash
# Builds the two sets of binaries the emulated tests need:
#   router: this tree, Multi-PAN on, simulation platform, with the core limits of the posix host build
#   stock:  unmodified OpenThread 53e832214 (the end devices), simulation platform
#   mgmt:   the same unmodified OpenThread with four more standard build switches on, so that its CLI has the
#           management commands `prefix`, `netdata register`, `networkdiagnostic` and `locate` (t09_tmf.py)
# Usage: tests/multipan-emu/build.sh [router|stock|mgmt|all]      (default: all)
set -euo pipefail

TREE="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="${MULTIPAN_EMU_BUILD:-$HOME/multipan-emu-build}"
STOCK_COMMIT=53e8322140dde7b26827332100504507cec9cc4e
WHAT="${1:-all}"

submodules() {
    (cd "$1" && git submodule update --init --depth 1 && cd third_party/mbedtls/repo && git submodule update --init --depth 1)
}

COMMON=(-GNinja -DOT_PLATFORM=simulation -DOT_COMMISSIONER=ON -DOT_JOINER=ON -DOT_FULL_LOGS=ON -DOT_LOG_LEVEL=INFO
    -DOT_LOG_LEVEL_DYNAMIC=ON -DOT_UPTIME=ON -DOT_LOG_OUTPUT=APP)

if [[ $WHAT == router || $WHAT == all ]]; then
    # Same limits as src/posix/platform/openthread-core-posix-config.h, which the real router host uses.
    DEFS="-DOPENTHREAD_CONFIG_COMMISSIONER_MAX_JOINER_ENTRIES=4 -DOPENTHREAD_CONFIG_MLE_MAX_CHILDREN=64"
    DEFS+=" -DOPENTHREAD_CONFIG_MLE_IP_ADDRS_PER_CHILD=16 -DOPENTHREAD_CONFIG_NUM_MESSAGE_BUFFERS=256"
    DEFS+=" -DOPENTHREAD_CONFIG_CLI_MAX_LINE_LENGTH=2200 -DOPENTHREAD_CONFIG_CLI_MAX_ARGS=70"
    DEFS+=" -DOPENTHREAD_CONFIG_CLI_UART_RX_BUFFER_SIZE=2200"
    submodules "$TREE"
    cmake "${COMMON[@]}" -S "$TREE" -B "$OUT/router" -DOT_MULTI_PAN=ON -DOT_MULTI_PAN_DEBUG_LOGS=ON \
        -DOT_COMPILE_WARNING_AS_ERROR=ON -DCMAKE_C_FLAGS="$DEFS" -DCMAKE_CXX_FLAGS="$DEFS"
    ninja -C "$OUT/router" ot-cli-ftd
fi

if [[ $WHAT == stock || $WHAT == mgmt || $WHAT == all ]]; then
    if [[ ! -d "$OUT/stock-src" ]]; then
        git -C "$TREE" cat-file -e "$STOCK_COMMIT" 2>/dev/null || git -C "$TREE" fetch --depth=200 origin feature/ot-multipan-v10
        git -C "$TREE" worktree add --detach "$OUT/stock-src" "$STOCK_COMMIT"
    fi
    submodules "$OUT/stock-src"
fi

if [[ $WHAT == stock || $WHAT == all ]]; then
    cmake "${COMMON[@]}" -S "$OUT/stock-src" -B "$OUT/stock"
    ninja -C "$OUT/stock" ot-cli-ftd ot-cli-mtd
fi

if [[ $WHAT == mgmt || $WHAT == all ]]; then
    cmake "${COMMON[@]}" -S "$OUT/stock-src" -B "$OUT/stock-mgmt" -DOT_BORDER_ROUTER=ON -DOT_SERVICE=ON \
        -DOT_NETDIAG_CLIENT=ON -DOT_ANYCAST_LOCATOR=ON
    ninja -C "$OUT/stock-mgmt" ot-cli-ftd
fi
