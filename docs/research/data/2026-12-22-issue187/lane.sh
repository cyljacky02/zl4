#!/usr/bin/env bash
# The #187 lane: build the unmodified product, #172's movement test adapter
# and, on request, mutants of either from one source archive, then run the
# wire cases. Inside a disposable lab guest, as the ordinary user.
#
#   lane.sh ZIG SRC_TARBALL COMMIT RUN_DIR EXPECT_KERNEL EXPECT_BOOT PHASE...
#
# SRC_TARBALL is `git archive COMMIT` of the repository. RUN_DIR is on tmpfs
# and may exist from an earlier call; a phase never overwrites its output.
#   build:NAME[+adapter]        NAME is `product` or a mutation of mutate.py
#   retiring:NAME[:CASE,...]    udp_retiring.sh on that binary; without cases
#                               the product's rows, or the adapter's
#   SUITE:NAME[:ARG,...]        another runner of test/wire, by its name
#                               without .sh: one that makes its own output
#                               directory, or one that appends to a file
# Each build and each run holds the timing lock once; nothing nests.
set -uo pipefail
zig=$1 tarball=$(realpath "$2") commit=$3 run=$4 want_kernel=$5 want_boot=$6
shift 6
rec=docs/research/data/2026-12-22-issue187
[[ $(uname -r) == "$want_kernel" && $(cat /proc/sys/kernel/random/boot_id) == "$want_boot" ]] || { echo "wrong guest" >&2; exit 2; }
mkdir -p "$run"; cd "$run"; run=$PWD
[[ -d src-$commit ]] || { mkdir "src-$commit" && tar -xzf "$tarball" -C "src-$commit"; } || exit 2
src=$run/src-$commit wire=$run/src-$commit/test/wire
note() { echo "$(date -u +%FT%TZ) $*" | tee -a phase.log; }
note "== $(uname -r) boot $want_boot commit $commit tarball $(sha256sum "$tarball" | cut -d' ' -f1) tmpKB $(df --output=avail -k /tmp | tail -1)"
locked() { flock -x -w 7200 /tmp/zl4-167-timing.lock "$@"; }
bin() { echo "$run/zl4-${commit:0:8}-$1"; }
build() { # NAME[+adapter]
  local rc=0 to name=${1%+adapter} tree=$run/tree
  to=$(bin "$1")
  [[ ! -e $to ]] || { note "$to exists"; return 2; }
  rm -rf "$tree"; mkdir "$tree"; tar -xzf "$tarball" -C "$tree"
  if [[ $1 == *+adapter ]]; then
    (cd "$tree" && GIT_CEILING_DIRECTORIES=$run git apply --verbose "$src/docs/research/data/2026-12-22-issue172-tip/movement-test-adapter.diff") >> "build-$1.log" 2>&1 || { note "build $1: the adapter does not apply"; return 2; }
    # Inside some other checkout git apply can skip every file and exit 0.
    ! cmp -s "$tree/src/udp.zig" "$src/src/udp.zig" || { note "build $1: the adapter changed nothing"; return 2; }
  fi
  [[ $name == product ]] || python3 -IB "$src/$rec/mutate.py" "$tree" "$name" || return 2
  (cd "$tree" && ZIG_GLOBAL_CACHE_DIR=$run/gcache locked timeout -k 10 1200 "$zig" build -j1 --release \
    -Dcommit="$commit$([[ $name == product ]] || echo "-mutant-$name")" --cache-dir "$run/cache" --prefix "$run/out") >> "build-$1.log" 2>&1 || rc=$?
  [[ $rc -eq 0 ]] && cp out/bin/zl4 "$to"
  rm -rf cache out
  note "build $1 rc=$rc $([[ $rc -ne 0 ]] || { sha256sum "$to"; "$to" -V; } | tr '\n' ' ')"
  return $rc
}
for phase in "$@"; do
  what=${phase%%:*} rest=${phase#*:}
  if [[ $what == build ]]; then build "$rest"; continue; fi
  name=${rest%%:*} cases=
  [[ $rest == "$name" ]] || cases=${rest#*:}
  out=${commit:0:8}-$what-$name n=1
  while [[ -e $out.log ]]; do n=$((n + 1)); out=${commit:0:8}-$what-$name.$n; done
  rc=0
  if [[ $what == retiring ]]; then
    list=(); [[ -z $cases ]] || IFS=, read -ra list <<< "$cases"
    [[ -n $cases || $name != *+adapter ]] || mapfile -t list < <(python3 -IB "$wire/udp_retiring.py" --list-adapter)
    locked bash "$wire/udp_retiring.sh" "$(bin "$name")" "$run/$out.jsonl" "${list[@]}" > "$out.log" 2>&1 || rc=$?
    rows=$out.jsonl
  elif grep -q '^#   '"$what"'.sh ZL4 OUT.jsonl' "$wire/$what.sh"; then
    locked bash "$wire/$what.sh" "$(bin "$name")" "$run/$out.jsonl" ${cases//,/ } > "$out.log" 2>&1 || rc=$?
    rows=$out.jsonl
  else
    ZL4_TIMING_LOCK=none locked bash "$wire/$what.sh" "$(bin "$name")" "$run/$out" "" ${cases//,/ } > "$out.log" 2>&1 || rc=$?
    rows=$out/rows.jsonl
  fi
  note "$out rc=$rc pass=$(grep -c '"verdict": "pass"' "$rows") of $(wc -l < "$rows")"
done
rm -rf tree
note "end leftover=$(pgrep -c -u "$(id -u)" -f "$run/zl4-")"
