#!/usr/bin/env bash
# #189 tick-vs-grace session. Runs under ONE exclusive timing lock taken by the
# caller (no nested locks). Usage:
#   session.sh S WANT_KERNEL WANT_BOOT ZIG STEP...
# STEP: build:NAME:TARBALL:COMMIT   release build of TARBALL into S/NAME
#       wire:NAME:CASES:ROUNDS      control_retirement.sh S/NAME/zig-out/bin/zl4 (driver from S/driver)
#       unit:NAME:TARBALL:FILTER    zig test (ReleaseFast, evidence 0) with --test-filter FILTER (| separated)
#       suite:NAME:TARBALL          zig build test -j1 --summary all
set -uo pipefail
S=$1 WANT_KERNEL=$2 WANT_BOOT=$3 ZIG=$4; shift 4
cd "$S"
[[ $(uname -r) == "$WANT_KERNEL" ]] || { echo "kernel $(uname -r) != $WANT_KERNEL"; exit 3; }
[[ $(cat /proc/sys/kernel/random/boot_id) == "$WANT_BOOT" ]] || { echo "boot changed"; exit 3; }
avail=$(df --output=avail -k "$S" | tail -1)
(( avail > ${MINFREE_KB:-2000000} )) || { echo "preflight: only ${avail} KiB free"; exit 3; }
echo "== session $(date -Is) kernel $(uname -r) boot $WANT_BOOT free ${avail}KiB zig $($ZIG version)"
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
      echo "build rc=$?"; sha256sum "$S/$name/zig-out/bin/zl4"; "$S/$name/zig-out/bin/zl4" -V ;;
    wire)
      WATCHDOG=900 bash "$S/driver/control_retirement.sh" "$S/$name/zig-out/bin/zl4" --cases "$a" --rounds "$b" > "$S/wire-$name-$c.jsonl" 2> "$S/wire-$name-$c.err"
      r=$?; echo "wire rc=$r"; (( r == 0 )) || rc_all=1
      python3 - "$S/wire-$name-$c.jsonl" <<'PY'
import json, sys
for l in open(sys.argv[1]):
    r = json.loads(l)
    if 'case' in r:
        print(r['case'], r['round'], 'end=', r.get('end'), 'ok=', r.get('ok'), 'exit=', r.get('exit'), 'took=', r.get('term_to_exit_ms'),
              'peer=', r.get('peer_end'), r.get('peer_end_ms'), 'repl=', r.get('tcp_replacement_accepts'), 'fs=', r.get('log_fail_stop'),
              'pre=', r.get('precondition'), 'at=', r.get('term_at_s'))
    else:
        print(r)
PY
      ;;
    unit)
      mkdir -p "$S/$name" && tar -xzf "$S/$a" -C "$S/$name"
      printf 'pub const experimental_zc_slots: u8 = 4;\npub const evidence_events: u24 = 0;\npub const zc_slot_used_mask = false;\n' > "$S/$name/unit_opts.zig"
      filters=(); IFS='|' read -ra fs <<<"$b"; for f in "${fs[@]}"; do filters+=(--test-filter "$f"); done
      iso 1500 "$S/$name" "$ZIG" test -OReleaseFast --dep build_options -Mroot=src/main.zig -Mbuild_options=unit_opts.zig "${filters[@]}" > "$S/unit-$name.log" 2>&1
      echo "unit rc=$?"; tail -30 "$S/unit-$name.log" ;;
    suite)
      mkdir -p "$S/$name" && tar -xzf "$S/$a" -C "$S/$name"
      iso 2400 "$S/$name" "$ZIG" build test -j1 --summary all > "$S/suite-$name.log" 2>&1
      r=$?; echo "suite rc=$r"; (( r == 0 )) || rc_all=1; grep -E "Build Summary|failed|passed|skipped" "$S/suite-$name.log" | tail -15 ;;
  esac
done
echo "== end $(date -Is) rc_all=$rc_all"
