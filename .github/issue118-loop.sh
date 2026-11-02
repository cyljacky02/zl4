#!/usr/bin/env bash
# SCRATCH, Issue 118 feedback loop. Not for merge.
#
# Runs the worker lifecycle tests (workers.test.*) in Debug, in a build with
# the event recorder off and one with it on, and counts the symptom Issue 118
# reports: releasing a live worker from the main thread asks the kernel to
# unregister its provided-buffer ring, the SINGLE_ISSUER ring refuses with
# EEXIST, and Debug prints `unexpected errno: 17` plus a stack trace through
# BufRing.deinit.
#
# GREEN: every run passes and prints no such trace. RED otherwise; exit 1.
# Needs Linux and Zig 0.17.0 on PATH. Extra arguments are optimize modes
# (default: Debug).
set -uo pipefail
out=${RUNNER_TEMP:-/tmp}/issue118
mkdir -p "$out"
modes=("$@")
[ ${#modes[@]} -gt 0 ] || modes=(Debug)
echo "LOOP kernel=$(uname -r) commit=$(git rev-parse --short=12 HEAD) zig=$(zig version)"
verdict=GREEN
for mode in "${modes[@]}"; do
  for events in 0 256; do
    opts="$out/options-$events.zig"
    printf 'pub const experimental_zc_slots: u8 = 4;\npub const evidence_events: u24 = %s;\n' "$events" > "$opts"
    log="$out/workers-$mode-$events.log"
    filters=(--test-filter 'workers.test.')
    for f in ${ISSUE118_EXTRA_FILTERS-}; do filters+=(--test-filter "$f"); done
    zig test -O"$mode" --dep build_options -Mroot=src/main.zig -Mbuild_options="$opts" \
      "${filters[@]}" > "$log" 2>&1
    status=$?
    # Minimisation cases count their own traces (captured, never printed).
    errno17=$(grep -c 'unexpected errno: 17' "$log")
    via_bufring=$(grep -cE 'src/bufring\.zig:[0-9]+:[0-9]+: 0x[0-9a-f]+ in deinit' "$log")
    summary=$(grep -E '^All [0-9]+ tests passed|[0-9]+ passed; [0-9]+ skipped; [0-9]+ failed' "$log" | tail -n 1)
    echo "LOOP mode=$mode evidence=$events exit=$status unexpected_errno_17=$errno17 via_bufring_deinit=$via_bufring summary='$summary'"
    grep -E '^[0-9]+/[0-9]+ workers\.test\.' "$log" | sed 's/^/LOOP   /'
    grep -E '^MIN ' "$log" | sed "s/^/LOOP   $mode evidence=$events /"
    echo "::group::full log: $mode, evidence $events"
    cat "$log"
    echo "::endgroup::"
    [ "$status" = 0 ] || verdict=RED
    [ "$errno17" = 0 ] || verdict=RED
    [ "$via_bufring" = 0 ] || verdict=RED
  done
done
# The first trace, for the record.
first=$(grep -l 'unexpected errno: 17' "$out"/workers-*.log 2>/dev/null | head -n 1)
if [ -n "$first" ]; then
  echo "LOOP first trace ($(basename "$first")):"
  grep -A 24 -m 1 'unexpected errno: 17' "$first" | grep -E '^unexpected|: 0x[0-9a-f]+ in ' | sed -E 's#^.*/(lib/std/|src/)#\1#; s/^/LOOP   /'
fi
echo "LOOP VERDICT: $verdict"
[ "$verdict" = GREEN ]
