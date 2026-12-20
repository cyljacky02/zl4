#!/usr/bin/env bash
# Combined #174 + #181 (+ #175 regression) lane on z149-next for the merge of
# 3b6a2e0 and cc3e055 onto ec2db20. ONE exclusive /tmp/zl4-167-timing.lock for
# the whole lane (no nested lock: every runner gets ZL4_TIMING_LOCK=none),
# Zig 0.17.0 -j1 --release, fresh scratch, every proxy unprivileged in a fresh
# netns under a watchdog. No guest-global change.
#   bash lane.sh <inputs dir> <green id> <red id> [steps]
# inputs: <id>.tgz (git archive of each tree), cell_pick.py, nofile_live.py
set -u
IN=$1 G=$2 RD=$3 steps=${4:-build,conf,cell,plan,claim,runner,pick,red,nofile,unit}
Z=/home/bread.guest/w/zig-aarch64-linux-0.17.0/zig
[[ $(uname -r) == 6.18.68-061868-generic ]] || { echo "wrong kernel"; exit 2; }
[[ $(cat /proc/sys/kernel/random/boot_id) == ee87f85e-cbb3-4693-b763-9cfcd5366afc ]] || { echo "new boot"; exit 2; }
R=/home/bread.guest/z167-lab/merge174-181-$(date +%s)-$$
mkdir -p "$R/green" "$R/red"
tar -xzf "$IN/$G.tgz" -C "$R/green" && tar -xzf "$IN/$RD.tgz" -C "$R/red" || exit 2
echo "run=$R"; uname -a; cat /proc/sys/kernel/random/boot_id; date; ulimit -Sn; ulimit -Hn
sha256sum "$IN"/*.tgz "$IN/cell_pick.py" "$IN/nofile_live.py"
cat /proc/sys/net/ipv4/ip_local_port_range
export ZIG_GLOBAL_CACHE_DIR=$R/zcache ZL4_TIMING_LOCK=none
BIN=$R/out/bin/zl4
nsrun() {  # fresh netns, unprivileged, no-new-privs, watchdog
  local t=$1; shift
  sudo -n timeout -k 5 "$t" unshare -n --fork bash -ec '
    [[ $(readlink /proc/self/ns/net) != $(readlink /proc/1/ns/net) ]]
    ip link set lo up
    exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs "$@"
  ' _ "$@"
}
(
  flock -x -w 1200 9 || { echo "lock timeout"; exit 3; }
  echo "lock acquired $(date)"
  [[ $("$Z" version) == 0.17.0 ]] || exit 4
  cd "$R/green"
  if [[ $steps == *build* ]]; then
    "$Z" fmt --check src build.zig; echo "fmt exit=$?"
    timeout 900 "$Z" build -j1 --release -Dcommit="$G" --prefix "$R/out" > "$R/build.log" 2>&1; echo "build exit=$?"
    tail -3 "$R/build.log"; [ -x "$BIN" ] || exit 5
    sha256sum "$BIN"; "$BIN" -V
  fi
  if [[ $steps == *conf* ]]; then
    echo "== -t compatibility $(date +%T)"
    for f in zl4.conf.example bench/conf/*.conf; do
      [ -f "$f" ] || continue
      "$BIN" -t -c "$f" > "$R/conf-$(basename "$f").txt" 2>&1; echo "conf $f exit=$?"
    done
  fi
  if [[ $steps == *cell* ]]; then
    echo "== #181 cell_wire green $(date +%T)"
    bash test/wire/cell_wire.sh "$BIN" "$R/cell" "green" > "$R/cell.summary" 2>&1; echo "cell exit=$?"
    grep -v ' pass ' "$R/cell.summary" | head -20; echo "pass=$(grep -c ' pass ' "$R/cell.summary")"
  fi
  if [[ $steps == *plan* ]]; then
    echo "== #174 plan_wire green $(date +%T)"
    bash test/wire/plan_wire.sh "$BIN" "$R/plan" "green" > "$R/plan.summary" 2>&1; echo "plan exit=$?"
    grep -v ' pass ' "$R/plan.summary" | head -20; echo "pass=$(grep -c ' pass ' "$R/plan.summary")"
  fi
  if [[ $steps == *claim* ]]; then
    echo "== #175 endpoint_claim green $(date +%T)"
    bash test/wire/endpoint_claim.sh "$BIN" "$R/claim" "green" > "$R/claim.summary" 2>&1; echo "claim exit=$?"
    grep -v ' pass ' "$R/claim.summary" | head -20; echo "pass=$(grep -c ' pass ' "$R/claim.summary")"
  fi
  if [[ $steps == *runner* ]]; then
    echo "== #174 runner_check on merged plan_wire.py $(date +%T)"
    for spec in "pick" "pick --cpu 3" "reuse" "orphan"; do
      read -ra a <<< "$spec"
      WATCHDOG=600 bash test/wire/runner_check.sh "$BIN" test/wire/plan_wire.py "$R/check" green "${a[@]}"; echo "check $spec exit=$?"
    done
  fi
  if [[ $steps == *pick* ]]; then
    echo "== cell_wire rlimit-launch pick check $(date +%T)"
    for who in green red; do
      for cpu in any 3; do
        n=40; [ $who = red ] && n=20
        nsrun 600 python3 -IuB "$IN/cell_pick.py" "$R/$who/test/wire" "$BIN" "$R/pick-$who-$cpu" "$n" "$cpu" >> "$R/pick.jsonl" 2>> "$R/pick.err"
        echo "pick $who cpu=$cpu exit=$?"
      done
    done
    python3 -IBc 'import json,sys
for l in open(sys.argv[1]): r=json.loads(l); print(r["cpu"], r["trials"], "wrong", r["wrong_picks"], "not0", r["not_exit_0"], "offsets", r["offsets"], r["verdict"], r["audit_problem"])' "$R/pick.jsonl"
  fi
  if [[ $steps == *red* ]]; then
    echo "== #181 cell_wire nofile cases with the pre-fix merge harness $RD $(date +%T)"
    (cd "$R/red" && bash test/wire/cell_wire.sh "$BIN" "$R/cell-red" "red-$RD" cells_capacity cells_with_health receipts_nofile receipts_blind receipts_aux > "$R/cell-red.summary" 2>&1; echo "cell red exit=$?")
    cat "$R/cell-red.summary"
  fi
  if [[ $steps == *nofile* ]]; then
    echo "== #175 nofile live $(date +%T)"
    for spec in "32 max 48" "32 32 48"; do
      read -r s h n <<< "$spec"
      nsrun 60s python3 -IuB "$IN/nofile_live.py" "$BIN" "$R/nofile-$s-$h-$n" "$s" "$h" "$n" >> "$R/nofile.jsonl" 2>> "$R/nofile.err"; echo "nofile $spec exit=$?"
    done
    cat "$R/nofile.jsonl"
  fi
  if [[ $steps == *unit* ]]; then
    echo "== full unit suite $(date +%T)"
    nsrun 1800 env HOME=/home/bread.guest ZIG_GLOBAL_CACHE_DIR="$R/zcache" bash -c 'cd "$1" && exec "$2" build test -j1 --release --summary line' _ "$R/green" "$Z" > "$R/unit.log" 2>&1; echo "unit exit=$?"
    grep -E 'Build Summary|error:|FAIL|failed|passed|skipped' "$R/unit.log" | grep -v 'io_uring\|worker 0 failed\|mmap(\|NAPI\|failed command' | tail -20
  fi
  echo "leftover zl4 processes: $(pgrep -u "$(id -u)" -x zl4 | wc -l)"
  echo "done $(date)"
) 9>/tmp/zl4-167-timing.lock
