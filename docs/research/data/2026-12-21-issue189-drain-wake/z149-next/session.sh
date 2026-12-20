#!/usr/bin/env bash
# #189 drain-wake follow-up session. Runs under ONE exclusive timing lock taken
# by the caller (no nested locks: the #190 wrapper runs with
# ZL4_TIMING_LOCK=none). Usage:
#   session.sh S WANT_KERNEL WANT_BOOT ZIG STEP...
# STEP: build:NAME:TARBALL:COMMIT   release build of TARBALL into S/NAME
#       unit:NAME:TARBALL:FILTER    zig test (ReleaseFast, evidence 0), --test-filter FILTER (| separated)
#       wire:NAME:CASES:ROUNDS:TAG  S/NAME's own test/wire/control_retirement.sh on S/NAME's zl4
#       w190:NAME                   S/NAME's own test/wire/listener_withdrawal.sh on S/NAME's zl4
#       suite:NAME:TARBALL          zig build test -j1 --summary all, Debug then ReleaseFast
set -uo pipefail
S=$1 WANT_KERNEL=$2 WANT_BOOT=$3 ZIG=$4; shift 4
cd "$S"
[[ $(uname -r) == "$WANT_KERNEL" ]] || { echo "kernel $(uname -r) != $WANT_KERNEL"; exit 3; }
[[ $(cat /proc/sys/kernel/random/boot_id) == "$WANT_BOOT" ]] || { echo "boot changed"; exit 3; }
avail=$(df --output=avail -k "$S" | tail -1)
(( avail > ${MINFREE_KB:-2000000} )) || { echo "preflight: only ${avail} KiB free"; exit 3; }
echo "== session $(date -Is) kernel $(uname -r) boot $WANT_BOOT free ${avail}KiB mem_avail $(awk '/MemAvailable/{print $2}' /proc/meminfo)KiB zig $($ZIG version)"
export ZIG_GLOBAL_CACHE_DIR=$S/zcache
iso() { # private netns, unprivileged, no new privs
  sudo -n timeout -k 10 "$1" unshare -n --fork bash -ec '
    [[ $(readlink /proc/self/ns/net) != $(readlink /proc/1/ns/net) ]]
    ip link set lo up
    cd "$1"; zgc=$2; shift 2
    exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
      env HOME=/home/bread.guest ZIG_GLOBAL_CACHE_DIR="$zgc" "$@"' _ "$2" "$ZIG_GLOBAL_CACHE_DIR" "${@:3}"
}
rc_all=0
for step in "$@"; do
  IFS=: read -r kind name a b c <<<"$step"
  echo "== $(date -Is) step $step"
  case $kind in
    build)
      mkdir -p "$S/$name" && tar -xzf "$S/$a" -C "$S/$name"
      ( cd "$S/$name" && timeout 1500 "$ZIG" build --release -Dcommit="$b" -j1 ) > "$S/$name.build.log" 2>&1
      r=$?; echo "build rc=$r"; (( r == 0 )) || { rc_all=1; tail -40 "$S/$name.build.log"; }
      sha256sum "$S/$name/zig-out/bin/zl4"; "$S/$name/zig-out/bin/zl4" -V ;;
    unit)
      mkdir -p "$S/u-$name" && tar -xzf "$S/$a" -C "$S/u-$name"
      printf 'pub const experimental_zc_slots: u8 = 4;\npub const evidence_events: u24 = 0;\npub const zc_slot_used_mask = false;\n' > "$S/u-$name/unit_opts.zig"
      filters=(); IFS='|' read -ra fs <<<"$b"; for f in "${fs[@]}"; do filters+=(--test-filter "$f"); done
      iso 1500 "$S/u-$name" "$ZIG" test -OReleaseFast --dep build_options -Mroot=src/main.zig -Mbuild_options=unit_opts.zig "${filters[@]}" > "$S/unit-$name.log" 2>&1
      echo "unit rc=$?"; tail -40 "$S/unit-$name.log"
      rm -rf "$S/u-$name/.zig-cache" ;;
    wire)
      WATCHDOG=1500 bash "$S/$name/test/wire/control_retirement.sh" "$S/$name/zig-out/bin/zl4" --cases "$a" --rounds "$b" > "$S/wire-$name-$c.jsonl" 2> "$S/wire-$name-$c.err"
      r=$?; echo "wire rc=$r"
      python3 - "$S/wire-$name-$c.jsonl" <<'PY'
import json, sys
for l in open(sys.argv[1]):
    r = json.loads(l)
    if 'case' in r:
        print(r['case'], r['round'], 'end=', r.get('end'), 'ok=', r.get('ok'), 'exit=', r.get('exit'), 'took=', r.get('term_to_exit_ms'),
              'peer=', r.get('peer_end'), r.get('peer_end_ms'), 'repl=', r.get('tcp_replacement_accepts'), 'fs=', r.get('log_fail_stop'),
              'sqref=', r.get('log_sq_refusals_in_drain'), 'sup=', r.get('supervisor'), 'pre=', r.get('precondition'), 'at=', r.get('term_at_s'))
    else:
        print(r)
PY
      ;;
    w190)
      ZL4_TIMING_LOCK=none bash "$S/$name/test/wire/listener_withdrawal.sh" "$S/$name/zig-out/bin/zl4" "$S/w190-$name" "$name" > "$S/w190-$name.out" 2>&1
      r=$?; echo "w190 rc=$r"; (( r == 0 )) || rc_all=1; tail -60 "$S/w190-$name.out" ;;
    suite)
      for mode in debug release; do
        d=$S/suite-$name-$mode; mkdir -p "$d" && tar -xzf "$S/$a" -C "$d"
        extra=(); [[ $mode == release ]] && extra=(--release)
        echo "== $(date -Is) suite $mode"
        iso 2400 "$d" "$ZIG" build test -j1 --summary all "${extra[@]}" > "$S/suite-$name-$mode.log" 2>&1
        r=$?; echo "suite $mode rc=$r"; (( r == 0 )) || rc_all=1
        grep -E "Build Summary" "$S/suite-$name-$mode.log"; grep -E "run test .* (pass|fail)" "$S/suite-$name-$mode.log" | sed 's/MaxRSS.*//'
        grep -nE "error:|FAIL|failed" "$S/suite-$name-$mode.log" | head -20
        rm -rf "$d/.zig-cache"
      done ;;
  esac
done
echo "== end $(date -Is) rc_all=$rc_all free $(df --output=avail -k "$S" | tail -1)KiB"
