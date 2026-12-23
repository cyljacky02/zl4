#!/usr/bin/env bash
# The #182 Process / Wire lane: build one source tree, then run the
# cell_budget.py matrix against it, all under ONE exclusive timing lock taken
# by the caller (rows run with ZL4_TIMING_LOCK=none: no nested locks).
#
#   flock -x -w 1200 /tmp/zl4-167-timing.lock \
#     bash cell_budget_lane.sh ZIG SRC_TARBALL COMMIT RUN_DIR EXPECT_KERNEL EXPECT_BOOT [ROWSET]
#
# RUN_DIR must not exist; it is kept. ROWSET is `all` (default) or `quick`.
# rows.jsonl holds the judged rows (wire_verdict.py), rows.jsonl.raw what the
# driver printed; the summary says PASS only for a judged pass.
# The driver is the one beside this script, not the tarball's, so a baseline
# tree that predates the driver runs the same rows.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
zig=$1 tarball=$2 commit=$3 run=$4 want_kernel=$5 want_boot=$6 rowset=${7:-all}
[ "$(uname -r)" = "$want_kernel" ] || { echo "kernel $(uname -r) != $want_kernel" >&2; exit 2; }
[ "$(cat /proc/sys/kernel/random/boot_id)" = "$want_boot" ] || { echo "boot id changed" >&2; exit 2; }
mkdir "$run"
cd "$run"
mkdir src
tar -xzf "$tarball" -C src
{
  date -u +%FT%TZ
  uname -a
  cat /proc/sys/kernel/random/boot_id
  python3 --version
  "$zig" version
  df -h / | tail -1
  free -m | sed -n 2p
  cat /proc/sys/net/ipv4/ip_local_port_range
  sha256sum "$tarball"
} > identity.txt
( cd src && ZIG_GLOBAL_CACHE_DIR="$run/gcache" "$zig" build -j1 --release -Dcommit="$commit" ) > build.log 2>&1
cp src/zig-out/bin/zl4 "zl4-$commit"
rm -rf src/.zig-cache gcache
sha256sum "zl4-$commit" "$here/cell_budget.py" "$here/cell_budget.sh" "$here/cell_budget_lane.sh" \
  "$here/worker_trace.py" "$here/wire_verdict.py" "$here/wire_verdict.sh" >> identity.txt
"./zl4-$commit" -V >> identity.txt
export ZL4_TIMING_LOCK=none
bin="$run/zl4-$commit"
lane=$here/cell_budget.sh
out="$run/rows.jsonl"
row() { bash "$lane" "$out" "$bin" "$@" || true; }
for b in on off; do
  row isolate --busy 1 --budget $b --label "isolate1-$b"
  row isolate --busy 2 --budget $b --label "isolate2-$b"
  row reserve --busy 2 --bulk-cell shared --budget $b --label "reserve-shared-$b"
  if [ "$rowset" = all ]; then
    row reserve --busy 2 --bulk-cell enforced --budget $b --label "reserve-enforced-$b"
    row empty --busy 1 --flows 1 --budget $b --label "empty-flow-$b"
    row empty --busy 2 --flows 2 --budget $b --label "empty-cell-$b"
    row up --busy 1 --budget $b --label "up-$b"
    row isolate --busy 2 --flows 8 --offer 160 --workers 2 --budget $b --label "isolate2-w2-$b"
    if [ "$b" = on ]; then
      row isolate --busy 2 --first --label first-on
      row bytes --label mixed-bytes-on
      row empty --busy 1 --flows 2 --listener-pending 10 --label empty-listener-on
      row empty --busy 2 --flows 2 --listener-pending 10 --label empty-listener-cell-on
      row rollback --workers 2 --label rollback-w2-on
      row rollback --connects allowed --label rollback-control
    fi
    row flows --workers 2 --budget $b --label "flows-w2-$b"
    row rollback --budget $b --label "rollback-$b"
    row retire --budget $b --label "retire-$b"
  fi
done
python3 - "$out" <<'EOF'
import json, sys
for line in open(sys.argv[1]):
    r = json.loads(line)
    role = r.get('role') or (r.get('row') or {}).get('role', '?')
    if r.get('verdict') == 'pass':
        v = 'PASS'
    else:
        why = r.get('error') or r.get('invalid') or '; '.join(map(str, r.get('violations') or []))
        v = f"{str(r.get('verdict')).upper()} {why}"[:300]
    label = r.get('label') or (r.get('row') or {}).get('label', '?')
    print(f"{label:24} {role:15} {v}")
EOF
