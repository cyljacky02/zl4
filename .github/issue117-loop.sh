#!/usr/bin/env bash
# SCRATCH, Issue 117 feedback loop. Not for merge.
#
# Runs the out-of-descriptors accept test (workers.test.) in a build with the
# event recorder off and one with it on, and counts Issue 117's symptom: a TCP
# worker with no free descriptor re-arms accept from the failed completion, so
# it logs `worker 0: accept: ...` and counts conns_rejected once per lap of its
# loop instead of retrying once per tick.
#
# GREEN: every run passes. RED otherwise; exit 1.
# Needs Linux and Zig 0.17.0 on PATH. Arguments are optimize modes (default:
# Debug).
set -uo pipefail
out=${RUNNER_TEMP:-/tmp}/issue117
mkdir -p "$out"
modes=("$@")
[ ${#modes[@]} -gt 0 ] || modes=(Debug)
# The worker tests, and the lifecycle tests whose log capture this changes.
filters=(--test-filter 'worker.test.' --test-filter 'workers.test.')
echo "LOOP kernel=$(uname -r) commit=$(git rev-parse --short=12 HEAD) zig=$(zig version) nofile=$(ulimit -n)/$(ulimit -Hn)"
verdict=GREEN
for mode in "${modes[@]}"; do
  for events in 0 256; do
    opts="$out/options-$events.zig"
    printf 'pub const experimental_zc_slots: u8 = 4;\npub const evidence_events: u24 = %s;\n' "$events" > "$opts"
    log="$out/accept-$mode-$events.log"
    zig test -O"$mode" --dep build_options -Mroot=src/main.zig -Mbuild_options="$opts" \
      "${filters[@]}" > "$log" 2>&1
    status=$?
    warnings=$(grep -c 'worker 0: accept' "$log")
    summary=$(grep -E '^All [0-9]+ tests passed|[0-9]+ passed; [0-9]+ skipped; [0-9]+ failed' "$log" | tail -n 1)
    echo "LOOP mode=$mode evidence=$events exit=$status accept_warning_lines=$warnings summary='$summary'"
    grep -E '\[DEBUG-e117\]|^out of descriptors for|^worker lifecycle child:|SKIP|FAIL|out of descriptors.*\.\.\.|accept out of descriptors' "$log" | cut -c1-400 | sed 's/^/LOOP   /'
    echo "LOOP   first accept warnings:"
    grep -m 3 'worker 0: accept' "$log" | sed 's/^/LOOP     /'
    [ "$status" = 0 ] || verdict=RED
  done
done
echo "LOOP VERDICT: $verdict"
[ "$verdict" = GREEN ]
