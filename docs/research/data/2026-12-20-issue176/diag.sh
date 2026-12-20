#!/usr/bin/env bash
# Diagnostic (not product): plan_wire disjoint_tcp with the stop target logged,
# N times per build, each case under the exclusive timing lock via plan_wire.sh.
set -u
RUN=$1 N=$2; shift 2
for b in "$@"; do
  src=$RUN/$b/src
  cp /home/bread.guest/z167-lab/$(basename $RUN)/plan_wire_diag.py "$src/test/wire/plan_wire_diag.py"
  sed 's/plan_wire\.py/plan_wire_diag.py/' "$src/test/wire/plan_wire.sh" > "$src/test/wire/plan_wire_diag.sh"
  out=$RUN/$b/diag-$(date +%s); mkdir -p "$out"
  for i in $(seq 1 "$N"); do
    (cd "$src" && bash test/wire/plan_wire_diag.sh "$RUN/$b/out/bin/zl4" "$out/$i" "$b" disjoint_tcp 2>&1 | tail -1)
  done > "$out/summary.txt"
  echo "$b: $(grep -c ' pass' "$out/summary.txt") pass / $N; fails:"; grep -v ' pass' "$out/summary.txt"
  for i in $(seq 1 "$N"); do grep -q '"fail"' "$out/$i/rows.jsonl" && { echo "-- $i"; grep diag "$out/$i/stderr.log"; }; done
  echo "signalled non-zl4 in passing runs: $(grep -h diag "$out"/*/stderr.log | grep -vc 'bin/zl4')"
done
