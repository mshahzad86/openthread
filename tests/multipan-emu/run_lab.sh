#!/bin/bash
# Runs the rehearsals of the hardware test plan (h*.py) and prints one line per rehearsal. Exit status 1 if one failed.
# They use the devices in the configuration of the lab (`build.sh lab`). Logs go to the runs folder, under logs/.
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
        printf '%-15s exit %d  %s\n' "${names[$i]}" "$status" "$(grep '^RESULT' "$LOGS/${names[$i]}.log" || echo '(no result)')"
    done
}

run_group h1_links h3_lifecycle h4_mgmt
run_group h5_mesh h8_perf h9_pending
run_group h10_positions
grep -h -A2 '^FAIL' "$LOGS"/h*.log
exit $failed
