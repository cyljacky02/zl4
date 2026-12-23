#!/usr/bin/env bash
# Checkpoint lane for 94a6f99 (+#176): ONE exclusive /tmp/zl4-167-timing.lock,
# no nested lock (runners get ZL4_TIMING_LOCK=none), Zig 0.17.0 -j1, fresh
# scratch, every proxy unprivileged in a fresh netns under a watchdog.
#   bash lane176.sh <label> <id> <tree.tgz> <steps: build,staged,w190,claim,plan,cell,unit>
set -u
label=$1 id=$2 tgz=$3 steps=$4
case $(uname -r) in
  6.12.115+deb13.1-cloud-arm64) Z=/home/bread.guest/z167-lab/zig-aarch64-linux-0.17.0/zig; boot=7d8c4f7b-e26b-4c53-a16b-7c985cfe129b ;;
  6.18.68-061868-generic) Z=/home/bread.guest/w/zig-aarch64-linux-0.17.0/zig; boot=ee87f85e-cbb3-4693-b763-9cfcd5366afc ;;
  *) echo "unexpected kernel"; exit 2 ;;
esac
[[ $(cat /proc/sys/kernel/random/boot_id) == "$boot" && $(id -u) != 0 ]] || { echo "boot changed or root"; exit 2; }
R=/home/bread.guest/z167-lab/ckpt176-$label-$(date +%s)-$$
mkdir -p "$R/src" && cd "$R/src" && tar -xzf "$tgz"
echo "run=$R"; uname -a; cat /proc/sys/kernel/random/boot_id; id; date
sha256sum "$tgz"
export ZIG_GLOBAL_CACHE_DIR=$R/zcache ZL4_TIMING_LOCK=none
BIN=$R/out/bin/zl4
(
  flock -x -w 1200 9 || { echo "lock timeout"; exit 3; }
  echo "lock acquired $(date)"
  [[ $("$Z" version) == 0.17.0 ]] || exit 4
  if [[ $steps == *build* ]]; then
    "$Z" fmt --check src build.zig; echo "fmt exit=$?"
    timeout 900 "$Z" build -j1 --release -Dcommit="$id" --prefix "$R/out" > "$R/build.log" 2>&1; echo "build exit=$?"
    tail -3 "$R/build.log"
    [ -x "$BIN" ] || { grep -A6 'error:' "$R/build.log" | head -40; exit 5; }
    sha256sum "$BIN"; "$BIN" -V
  fi
  if [[ $steps == *staged* ]]; then
    echo "== #176 staged_start $(date +%T)"
    bash test/wire/staged_start.sh "$BIN" "$R/staged" "$label" > "$R/staged.summary" 2>&1; echo "staged exit=$?"
    grep -v ' pass' "$R/staged.summary" | head -20; echo "pass=$(grep -c ' pass' "$R/staged.summary") rows=$(wc -l < "$R/staged/rows.jsonl")"
  fi
  if [[ $steps == *w190* ]]; then
    echo "== #190 listener_withdrawal $(date +%T)"
    bash test/wire/listener_withdrawal.sh "$BIN" "$R/w190" "$label" > "$R/w190.summary" 2>&1; echo "w190 exit=$?"
    grep -v ' pass' "$R/w190.summary" | head -20; echo "pass=$(grep -c ' pass' "$R/w190.summary")"
  fi
  if [[ $steps == *claim* ]]; then
    echo "== endpoint_claim $(date +%T)"
    bash test/wire/endpoint_claim.sh "$BIN" "$R/claim" "$label" > "$R/claim.summary" 2>&1; echo "claim exit=$?"
    grep -v ' pass' "$R/claim.summary" | head -20; echo "pass=$(grep -c ' pass' "$R/claim.summary")"
  fi
  if [[ $steps == *plan* ]]; then
    echo "== plan_wire $(date +%T)"
    bash test/wire/plan_wire.sh "$BIN" "$R/plan" "$label" > "$R/plan.summary" 2>&1; echo "plan exit=$?"
    grep -v ' pass ' "$R/plan.summary" | head -20; echo "pass=$(grep -c ' pass ' "$R/plan.summary")"
  fi
  if [[ $steps == *cell* ]]; then
    echo "== #181 cell_wire $(date +%T)"
    bash test/wire/cell_wire.sh "$BIN" "$R/cell" "$label" > "$R/cell.summary" 2>&1; echo "cell exit=$?"
    grep -v ' pass ' "$R/cell.summary" | head -20; echo "pass=$(grep -c ' pass ' "$R/cell.summary")"
  fi
  if [[ $steps == *unit* ]]; then
    echo "== full unit suite $(date +%T)"
    sudo -n timeout -k 10 1500 unshare -n --fork bash -ec '
      [[ $(readlink /proc/self/ns/net) != $(readlink /proc/1/ns/net) ]]
      ip link set lo up
      cd "$1"
      exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
        env HOME=/home/bread.guest ZIG_GLOBAL_CACHE_DIR="$2" "$3" build test -j1 --summary all
    ' _ "$R/src" "$R/zcache" "$Z" > "$R/unit.log" 2>&1; echo "unit exit=$?"
    grep -E 'Build Summary' "$R/unit.log" | tail -3
  fi
  echo "leftover zl4 processes: $(pgrep -u "$(id -u)" -x zl4 | wc -l)"
  echo "done $(date)"
) 9>/tmp/zl4-167-timing.lock
