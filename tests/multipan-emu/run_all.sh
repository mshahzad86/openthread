#!/bin/bash
# Runs every emulated Multi-PAN test and prints one line per test. Exit status 1 if a test failed.
# Tests with different port offsets run at the same time. Logs go to the runs folder, under logs/.
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${MULTIPAN_EMU_BUILD:-$HOME/multipan-emu-build}"
LOGS="${MULTIPAN_EMU_RUNS:-$OUT/runs}/logs"
mkdir -p "$LOGS"
failed=0

run_group()
{
    local pids=() names=() status
    for t in "$@"; do
        python3 "$HERE/$t.py" >"$LOGS/$t.log" 2>&1 &
        pids+=($!)
        names+=("$t")
    done
    for i in "${!pids[@]}"; do
        wait "${pids[$i]}"
        status=$?
        [[ $status == 0 ]] || failed=1
        printf '%-15s exit %d  %s\n' "${names[$i]}" "$status" \
            "$(grep '^RESULT' "$LOGS/${names[$i]}.log" || echo '(prints values, no checks)')"
    done
}

# t07 runs t01 twice itself, so t01 is not started here.
run_group t03_unicast t04_multicast t05_lifecycle
run_group t06_mesh t07_regression t08_pool
run_group t09_tmf t10_addrquery t11_source
run_group t12_takeover t13_entry t14_wildcard
grep -h -A2 '^FAIL' "$LOGS"/t*.log
exit $failed
