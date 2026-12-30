#!/bin/bash
# Builds the two sets of binaries the emulated tests need:
#   router: this tree, Multi-PAN on, simulation platform, with the core limits of the posix host build
#   stock:  unmodified OpenThread 53e832214 (the end devices), simulation platform
#   mgmt:   the same unmodified OpenThread with four more standard build switches on, so that its CLI has the
#           management commands `prefix`, `netdata register`, `networkdiagnostic` and `locate` (t09_tmf.py)
#   lab:    the devices in the configuration of the lab, for the rehearsals of the hardware test plan (h*.py):
#           the router as the posix host (`ot-cli`) with the cmake options of Onkar's build script, the end devices
#           as the stock posix host, each on a simulated radio co-processor (`ot-rcp`). Needs router and stock.
# Usage: tests/multipan-emu/build.sh [router|stock|mgmt|lab|all]      (default: all)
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

if [[ $WHAT == lab || $WHAT == all ]]; then
    [[ -d "$OUT/router" && -d "$OUT/stock" ]] || { echo "build router and stock first" >&2; exit 1; }
    # The radio co-processors: this tree with Multi-PAN for the router, the stock tree for the end devices.
    ninja -C "$OUT/router" ot-rcp
    ninja -C "$OUT/stock" ot-rcp
    # The hosts, with the options of tools/build_multipan_fix.sh and of the end-device build of the lab.
    POSIX=(-GNinja -DCMAKE_BUILD_TYPE=release -DOT_PLATFORM=posix -DOT_FULL_LOGS=ON -DOT_LOG_LEVEL=INFO -DOT_UPTIME=ON)
    cmake "${POSIX[@]}" -S "$TREE" -B "$OUT/lab-router" -DOT_COMMISSIONER=ON -DOT_MULTI_PAN=ON \
        -DOT_MULTI_PAN_DEBUG_LOGS=ON -DOT_PACKAGE_VERSION="$(git -C "$TREE" describe --tags --always)"
    ninja -C "$OUT/lab-router" ot-cli
    cmake "${POSIX[@]}" -S "$OUT/stock-src" -B "$OUT/lab-device" -DOT_JOINER=ON
    ninja -C "$OUT/lab-device" ot-cli
    cmake "${POSIX[@]}" -S "$OUT/stock-src" -B "$OUT/lab-device-mgmt" -DOT_JOINER=ON -DOT_COMMISSIONER=ON \
        -DOT_BORDER_ROUTER=ON -DOT_SERVICE=ON -DOT_NETDIAG_CLIENT=ON -DOT_ANYCAST_LOCATOR=ON
    ninja -C "$OUT/lab-device-mgmt" ot-cli
    # Launchers: `<launcher> <node_id>` starts one host on its radio co-processor (posix_node.py).
    mkdir -p "$OUT/lab"
    launcher() {
        printf '#!/bin/bash\nexec python3 "%s/tests/multipan-emu/posix_node.py" "%s" "%s" "$1"\n' "$TREE" "$2" "$3" >"$OUT/lab/$1"
        chmod +x "$OUT/lab/$1"
    }
    launcher router "$OUT/lab-router/src/posix/ot-cli" "$OUT/router/examples/apps/ncp/ot-rcp"
    launcher device "$OUT/lab-device/src/posix/ot-cli" "$OUT/stock/examples/apps/ncp/ot-rcp"
    launcher device-mgmt "$OUT/lab-device-mgmt/src/posix/ot-cli" "$OUT/stock/examples/apps/ncp/ot-rcp"
fi
