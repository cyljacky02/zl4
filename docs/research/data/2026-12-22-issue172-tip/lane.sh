#!/usr/bin/env bash
# The #172 tip lane: build the unmodified product and the movement test
# adapter (and, on request, its mutants) from one source archive, then run the
# wire cases. Inside a disposable lab guest, as the ordinary user.
#
#   lane.sh ZIG SRC_TARBALL COMMIT RUN_DIR EXPECT_KERNEL EXPECT_BOOT PHASE...
#
# SRC_TARBALL is `git archive COMMIT` of the repository. RUN_DIR is on tmpfs
# and may exist from an earlier call; a phase never overwrites its output.
#   build     product and adapter binaries
#   move      udp_move_transactional.sh --wildcard on the adapter, three orders
#   pinned    the pinned control on the product
#   refusals  udp_move_refusals.sh on the adapter, every case, three rounds
#   product   udp_move_refusals.sh on the product: must be refused as unlabelled
#   mutant:NAME[:CASE,...]  one mutant built, and the named refusal cases
#   recovery:BINARY[:CASE,...]  recovery_capacity.sh (#173) on `product`,
#             `adapter` or a mutant, which is built if it is not there yet;
#             without cases, that binary's own list
#   retirement  control_retirement.sh on the product, one round
#   unit      `zig build test` on the adapter tree (supporting only)
# Each build and each run holds the timing lock once; nothing nests.
set -uo pipefail
zig=$1 tarball=$(realpath "$2") commit=$3 run=$4 want_kernel=$5 want_boot=$6
shift 6
rec=docs/research/data/2026-12-22-issue172-tip
[[ $(uname -r) == "$want_kernel" && $(cat /proc/sys/kernel/random/boot_id) == "$want_boot" ]] || { echo "wrong guest" >&2; exit 2; }
mkdir -p "$run"; cd "$run"; run=$PWD
[[ -d src ]] || { mkdir src && tar -xzf "$tarball" -C src; } || exit 2
wire=$run/src/test/wire
note() { echo "$(date -u +%FT%TZ) $*" | tee -a phase.log; }
note "== $(uname -r) boot $want_boot commit $commit tarball $(sha256sum "$tarball" | cut -d' ' -f1) tmpKB $(df --output=avail -k /tmp | tail -1)"
locked() { flock -x -w 7200 /tmp/zl4-167-timing.lock "$@"; }
patched() { # NAME: a fresh tree with the adapter applied
  rm -rf tree; mkdir tree
  tar -xzf "$tarball" -C tree
  (cd tree && git apply --verbose "$run/src/$rec/movement-test-adapter.diff" 2>&1) >> "build-$1.log" || return 2
  # Inside some other checkout git apply can skip every file and exit 0.
  ! cmp -s tree/src/udp.zig src/src/udp.zig || { note "build $1: the patch changed nothing"; return 2; }
}
build() { # NAME [MUTATION]
  local tree=$run/src rc=0
  if [[ $1 != product ]]; then
    tree=$run/tree; patched "$1" || return 2
    [[ -z ${2:-} ]] || python3 -IB "$run/src/$rec/mutate.py" "$tree" "$2" || return 2
  fi
  [[ ! -e zl4-$1 ]] || { note "zl4-$1 exists"; return 2; }
  (cd "$tree" && ZIG_GLOBAL_CACHE_DIR=$run/gcache locked timeout -k 10 1200 "$zig" build -j1 --release \
    -Dcommit="$commit${2:+-mutant-$2}" --cache-dir "$run/cache" --prefix "$run/out") >> "build-$1.log" 2>&1 || rc=$?
  [[ $rc -eq 0 ]] && cp out/bin/zl4 "zl4-$1"
  rm -rf cache out
  note "build $1 rc=$rc $([[ $rc -ne 0 ]] || { sha256sum "zl4-$1"; "./zl4-$1" -V; } | tr '\n' ' ') udp.zig $(sha256sum "$tree/src/udp.zig" | cut -d' ' -f1)"
  return $rc
}
rows() { # OUT RUNNER BINARY ARGS...
  local out=$1 rc=0; shift
  [[ ! -e $out ]] || { note "$out exists"; return 2; }
  locked bash "$wire/$1" "$run/$2" "$run/$out" "${@:3}" > "$out.log" 2>&1 || rc=$?
  note "$out rc=$rc pass=$(grep -c '"verdict": "pass"' "$out") of $(wc -l < "$out")"
}
for phase in "$@"; do
  case $phase in
    build) build product; build adapter ;;
    move) rows move.jsonl udp_move_transactional.sh zl4-adapter --wildcard full-first nonfull-first connect-failure ;;
    pinned) rows pinned.jsonl udp_move_transactional.sh zl4-product --wildcard --pinned ;;
    refusals) c="socket memory descriptors submission pending"
      rows refusals.jsonl udp_move_refusals.sh zl4-adapter $c $c $c ;;
    product) rows product-refused.jsonl udp_move_refusals.sh zl4-product socket ;;
    mutant:*)
      IFS=: read -r _ name cases <<< "$phase"
      build "$name" "$name" && rows "mutant-$name.jsonl" udp_move_refusals.sh "zl4-$name" ${cases//,/ } ;;
    recovery:*)
      IFS=: read -r _ name cases <<< "$phase"
      [[ -e zl4-$name ]] || build "$name" "$name" || continue
      list=(product)
      [[ $name == product ]] || mapfile -t list < <(python3 -IB "$wire/recovery_capacity.py" --list-adapter)
      [[ -z $cases ]] || IFS=, read -ra list <<< "$cases"
      n=1; while [[ -e recovery-$name.$n.jsonl ]]; do n=$((n + 1)); done
      rows "recovery-$name.$n.jsonl" recovery_capacity.sh "zl4-$name" "${list[@]}" ;;
    retirement)
      rc=0; locked bash "$wire/control_retirement.sh" "$run/zl4-product" --rounds 1 > retirement.jsonl 2> retirement.log || rc=$?
      note "retirement rc=$rc" ;;
    unit)
      patched unit && { rc=0; locked sudo -n timeout -k 10 2400 unshare -n bash -ec '
        ip link set lo up; cd "$1"
        exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs env HOME="$5" \
          ZIG_GLOBAL_CACHE_DIR="$2/gcache" "$3" build test -j1 --release -Dcommit="$4" --cache-dir "$2/cache" --summary all
      ' _ "$run/tree" "$run" "$zig" "$commit" "$HOME" > unit.log 2>&1 || rc=$?
      rm -rf cache; note "unit rc=$rc $(grep 'Build Summary' unit.log)"; } ;;
    *) echo "unknown phase $phase" >&2; exit 2 ;;
  esac
done
rm -rf tree gcache
note "end leftover=$(pgrep -c -u "$(id -u)" -f "$run/zl4-")"
