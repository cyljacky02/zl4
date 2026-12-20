#!/usr/bin/env bash
# #174 runner lane on z156-floor or z149-next: ONE exclusive /tmp/zl4-167-timing.lock for
# the whole lane (no nested lock: every runner gets ZL4_TIMING_LOCK=none),
# Zig 0.17.0 -j1, fresh scratch per run.
#   bash lane174.sh <run dir> <steps> ...
# steps (comma list):
#   build:<id>:<tree.tgz>       build that tree into <run>/<id>
#   check:<label>:<id>:<runner.py>:<case>:<extra args, space separated>
#   plan:<label>:<id>:<wire dir>:<taskset cpu|any>:<cases space separated or all>
#   claim:<label>:<id>:<wire dir>:<taskset cpu|any>:<cases or all>
set -u
R=$1 steps=$2
case $(uname -r) in
  6.12.115+deb13.1-cloud-arm64) Z=/home/bread.guest/z167-lab/zig-aarch64-linux-0.17.0/zig; boot=7d8c4f7b-e26b-4c53-a16b-7c985cfe129b ;;
  6.18.68-061868-generic) Z=/home/bread.guest/w/zig-aarch64-linux-0.17.0/zig; boot=ee87f85e-cbb3-4693-b763-9cfcd5366afc ;;
  *) echo "unexpected kernel"; exit 2 ;;
esac
[[ $(cat /proc/sys/kernel/random/boot_id) == "$boot" ]] || { echo "new boot"; exit 2; }
mkdir -p "$R"
export ZIG_GLOBAL_CACHE_DIR=$R/zcache ZL4_TIMING_LOCK=none
(
  flock -x -w 1200 9 || { echo "lock timeout"; exit 3; }
  echo "lock acquired $(date) run=$R"; uname -a; cat /proc/sys/kernel/random/boot_id; strace -V | head -1
  IFS=, read -ra list <<< "$steps"
  for s in "${list[@]}"; do
    IFS=: read -ra f <<< "$s"
    echo "== $s $(date +%T)"
    case ${f[0]} in
      build)
        T=$R/${f[1]}
        mkdir -p "$T/src" && tar -xzf "${f[2]}" -C "$T/src" || exit 2
        sha256sum "${f[2]}"
        [[ $("$Z" version) == 0.17.0 ]] || exit 4
        (cd "$T/src" && "$Z" fmt --check src build.zig; echo "fmt exit=$?"
         timeout 900 "$Z" build -j1 --release -Dcommit="${f[1]}" --prefix "$T/out" > "$T/build.log" 2>&1; echo "build exit=$?")
        sha256sum "$T/out/bin/zl4"; "$T/out/bin/zl4" -V | cut -c1-60 ;;
      check)
        read -ra extra <<< "${f[5]:-}"
        bash "$R/wire/runner_check.sh" "$R/${f[2]}/out/bin/zl4" "${f[3]}" "$R/check" "${f[1]}" "${f[4]}" "${extra[@]}"
        echo "check exit=$?" ;;
      plan|claim)
        drv=plan_wire; [[ ${f[0]} == claim ]] && drv=endpoint_claim
        read -ra cases <<< "${f[5]}"; [[ ${f[5]} == all ]] && cases=()
        pin=(); [[ ${f[4]} != any ]] && pin=(taskset -c "${f[4]}")
        "${pin[@]}" bash "${f[3]}/$drv.sh" "$R/${f[2]}/out/bin/zl4" "$R/${f[0]}-${f[1]}" "${f[1]}" "${cases[@]}" > "$R/${f[0]}-${f[1]}.summary" 2>&1
        echo "${f[0]} exit=$?"; grep -vc ' pass ' "$R/${f[0]}-${f[1]}.summary"; grep -v ' pass ' "$R/${f[0]}-${f[1]}.summary" | head -20
        echo "pass=$(grep -c ' pass ' "$R/${f[0]}-${f[1]}.summary")" ;;
    esac
  done
  echo "done $(date)"
) 9>/tmp/zl4-167-timing.lock
