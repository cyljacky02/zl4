#!/usr/bin/env bash
# From repo root, host side: bash .../startup-suites.sh <vm> <final run dir> <baseline run dir> [suite...]
# Re-runs the startup and stats-bearing wire suites of earlier slices
# (#175 endpoint_claim, #176 staged_start, #174 plan_wire, #181 cell_wire,
# #190 listener_withdrawal) against the binaries two ownership/run.sh
# sessions already built: the final tree's and the baseline's. The final
# tree's drivers run both. One exclusive hold of the guest's timing lock for
# everything; each suite gets ZL4_TIMING_LOCK=none (no nested locks) and
# makes its own fresh namespace per case.
set -euo pipefail
vm=$1 final=$2 base=$3; shift 3
suites=("$@")
(( ${#suites[@]} )) || suites=(endpoint_claim staged_start plan_wire cell_wire listener_withdrawal)
lab=docs/research/data/2026-12-20-issue171/ownership
lsh() { limactl shell --workdir / "$vm" "$@"; }
r=$(lsh bash -ec 'df -h "$HOME" >&2; mktemp -d "$HOME/z167-lab/171-own-startup-XXXXXXXX"' _)
out=$lab/$vm/$(basename "$r")
mkdir -p "$out"
status=0
lsh flock -x -w 1200 /tmp/zl4-167-timing.lock timeout -k 10 3000 bash -ec '
  r=$1 final=$2 base=$3; shift 3
  cd "$final"
  { date -u; uname -a; cat /proc/sys/kernel/random/boot_id; df -h "$HOME" | tail -1;
    sha256sum "$final/zig-out/bin/zl4" "$base/zig-out/bin/zl4" test/wire/*.py; } > "$r/identity.txt"
  failed=0
  for s in "$@"; do
    for who in final base; do
      if [[ $who == final ]]; then exe=$final/zig-out/bin/zl4; else exe=$base/zig-out/bin/zl4; fi
      ZL4_TIMING_LOCK=none timeout 900 bash "test/wire/$s.sh" "$exe" "$r/$s-$who" "$who" >"$r/$s-$who.log" 2>&1 && rc=0 || rc=$?
      printf "%s %s %s\n" "$s" "$who" "$rc" | tee -a "$r/status.txt"
      if [[ $who == final ]] && (( rc )); then failed=1; fi
    done
  done
  exit "$failed"
' _ "$r" "$final" "$base" "${suites[@]}" || status=$?
lsh tar -C "$r" -czf - . | tar -C "$out" -xzf -
printf '%s: %s\n' "$out" "$status"
exit "$status"
