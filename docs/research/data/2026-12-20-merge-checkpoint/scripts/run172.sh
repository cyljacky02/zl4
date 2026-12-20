#!/usr/bin/env bash
set -euo pipefail
# Run from the repository root. LABEL also names a unique scratch directory.
vm=$1 mode=$2 label=$3 src=${4:-$PWD}
base=docs/research/data/2026-12-20-issue172
out=/tmp/zl4-ckpt/r172out/$vm-$label-$mode
mkdir "$out"
d=/home/bread.guest/z167-lab/ckpt172/$label-$mode
lshell() { limactl shell --workdir / "$vm" "$@"; }
lshell bash -ec 'mkdir -p "${1%/*}"; mkdir "$1"' _ "$d"
COPYFILE_DISABLE=1 tar --no-xattrs --no-mac-metadata -czf - -C "$src" src bench build.zig build.zig.zon -C "$PWD" test/wire/udp_move_transactional.{py,sh} -C "$PWD/$base/lab" mini-build.zig -C "$PWD/$base/combined" guest.sh | lshell tar xzf - -C "$d"
rc=0
lshell bash -ec 'cd "$1"; flock -x -w 1200 /tmp/zl4-167-timing.lock timeout -k 10 720 bash guest.sh "$2" "$3"' _ "$d" "$mode" "$label" >"$out/run.log" 2>&1 || rc=$?
printf 'exit=%s\n' "$rc" >>"$out/run.log"
lshell bash -ec 'cd "$1"; if [[ -f out.jsonl ]]; then gzip -c out.jsonl; fi' _ "$d" >"$out/out.jsonl.gz"
[[ -s $out/out.jsonl.gz ]] || rm "$out/out.jsonl.gz"
exit "$rc"
