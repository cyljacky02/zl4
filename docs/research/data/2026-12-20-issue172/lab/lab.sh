#!/usr/bin/env bash
# Host-side runner for the #172 acceptance record on the z156-floor lab guest
# (/tmp/explore-zl4-167/live.md). Every build and test in the guest runs as
# the ordinary user under one exclusive lock, never nested:
#   flock -x -w 1200 /tmp/zl4-167-timing.lock
# with Zig -j1. Guest scratch: ~/z167-lab/z172acc-<tag> (kept).
#
#   lab.sh build TAG SRCDIR LABEL   release binary (aarch64-linux) from SRCDIR
#   lab.sh unit  TAG SRCDIR LABEL   `zig build test -j1` (Worker Dispatch etc.)
#   lab.sh mini  TAG SRCDIR LABEL   one Debug unit binary (mini-build.zig), for
#                                   the negative-control matrix
#   lab.sh wire  BTAG RUN [ORDER..] test/wire/udp_move_transactional.sh from
#                                   this checkout against build BTAG
# SRCDIR holds src/, bench/, build.zig, build.zig.zon. Results land in
# $OUT (default /tmp/z172acc/out/<tag>).
set -euo pipefail
guest=z156-floor
Z=/home/bread.guest/z167-lab/zig-aarch64-linux-0.17.0/zig
G=/home/bread.guest/z167-lab
LOCK=/tmp/zl4-167-timing.lock
cmd=$1; shift
repo=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)

guest_sh() { limactl shell --workdir / "$guest" bash -s -- "$@"; }

push_src() { # tag srcdir
  local tgz=/tmp/z172acc/$1-src.tgz
  mkdir -p /tmp/z172acc
  (cd "$2" && COPYFILE_DISABLE=1 tar --no-xattrs --no-mac-metadata -czf "$tgz" src bench build.zig build.zig.zon)
  echo "src.tgz sha256 $(shasum -a 256 "$tgz" | cut -d' ' -f1)"
  limactl shell --workdir / "$guest" mkdir -p "$G/z172acc-$1"
  limactl copy "$tgz" "$guest:$G/z172acc-$1/src.tgz"
}

case $cmd in
build|unit|mini)
  tag=$1 src=$2 label=$3
  out=${OUT:-/tmp/z172acc/out/$tag}; mkdir -p "$out"
  push_src "$tag" "$src" | tee "$out/host.txt"
  [[ $cmd == mini ]] && limactl copy "$repo/docs/research/data/2026-12-20-issue172/lab/mini-build.zig" "$guest:$G/z172acc-$tag/mini-build.zig"
  set +e
  guest_sh "$G/z172acc-$tag" "$Z" "$cmd" "$label" "$LOCK" <<'EOF' | tee -a "$out/host.txt"
set -uo pipefail
d=$1 Z=$2 cmd=$3 label=$4 lock=$5
cd "$d"; rm -rf w; mkdir w; tar xzf src.tgz -C w
export ZIG_GLOBAL_CACHE_DIR=/home/bread.guest/z167-lab/z172acc-gcache ZIG_LOCAL_CACHE_DIR=$d/cache
echo "guest: $(uname -a) boot_id=$(cat /proc/sys/kernel/random/boot_id) uid=$(id -u) src.tgz=$(sha256sum src.tgz | cut -d' ' -f1) zig=$("$Z" version)"
cd w
if [[ $cmd == build ]]; then
  args=(build --release -Dtarget=aarch64-linux -Dcommit="$label" -j1 --summary all)
elif [[ $cmd == mini ]]; then
  cp ../mini-build.zig mini-build.zig
  args=(build --build-file mini-build.zig unit -j1 --summary all)
else
  args=(build test -Dcommit="$label" -j1 --summary all)
fi
echo "start $(date -u +%FT%TZ) flock -x -w 1200 $lock timeout 3600 zig ${args[*]}"
flock -x -w 1200 "$lock" timeout 3600 "$Z" "${args[@]}" >"$d/$cmd.log" 2>&1
rc=$?
echo "end $(date -u +%FT%TZ) rc=$rc"
if [[ $cmd == build && $rc -eq 0 ]]; then
  cp zig-out/bin/zl4 "$d/zl4"
  echo "zl4 sha256 $(sha256sum "$d/zl4" | cut -d' ' -f1)"
  echo "zl4 -V: $("$d/zl4" -V 2>&1)"
fi
exit $rc
EOF
  rc=${PIPESTATUS[0]}
  limactl copy "$guest:$G/z172acc-$tag/$cmd.log" "$out/$cmd.log" || true
  exit "$rc"
  ;;
wire)
  btag=$1 run=$2; shift 2
  out=${OUT:-/tmp/z172acc/out/$run}; mkdir -p "$out"
  d=$G/z172acc-$run
  limactl shell --workdir / "$guest" mkdir -p "$d/wire"
  for f in udp_move_transactional.sh udp_move_transactional.py; do
    limactl copy "$repo/test/wire/$f" "$guest:$d/wire/$f"
  done
  echo "host: $(git -C "$repo" rev-parse HEAD) driver sha256 $(shasum -a 256 "$repo/test/wire/udp_move_transactional.py" | cut -d' ' -f1) dirty=$(git -C "$repo" status --porcelain test/wire | wc -l | tr -d ' ')" | tee "$out/host.txt"
  set +e
  guest_sh "$d" "$G/z172acc-$btag/zl4" "$LOCK" "$@" <<'EOF' 2>&1 | tee -a "$out/host.txt"
set -uo pipefail
d=$1 zl4=$2 lock=$3; shift 3
cd "$d"; chmod +x wire/udp_move_transactional.sh; : >out.jsonl
echo "guest: $(uname -a) boot_id=$(cat /proc/sys/kernel/random/boot_id) uid=$(id -u) zl4=$(sha256sum "$zl4" | cut -d' ' -f1) range=$(cat /proc/sys/net/ipv4/ip_local_port_range | tr -s '\t ' ' ')"
echo "start $(date -u +%FT%TZ)"
flock -x -w 1200 "$lock" wire/udp_move_transactional.sh "$zl4" out.jsonl "$@"
rc=$?
echo "end $(date -u +%FT%TZ) rc=$rc range=$(cat /proc/sys/net/ipv4/ip_local_port_range | tr -s '\t ' ' ')"
exit $rc
EOF
  rc=${PIPESTATUS[0]}
  limactl copy "$guest:$d/out.jsonl" "$out/out.jsonl"
  python3 - "$out/out.jsonl" <<'PY'
import json, sys
for line in open(sys.argv[1]):
    r = json.loads(line)
    print(r['order'], 'status', r['status'], 'exit', r.get('exit'), r.get('precondition', ''),
          {k: len(v) for k, v in r.get('errors_by_category', {}).items()}, 'absent', len(r.get('absent', [])))
    for e in r['errors']:
        print('   ', e)
PY
  exit "$rc"
  ;;
*) echo "unknown $cmd" >&2; exit 2 ;;
esac
