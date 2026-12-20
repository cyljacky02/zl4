#!/usr/bin/env bash
# Guest z149-next only. One build of 8dfb1d2 from git archive, under the
# exclusive guest lock, Zig 0.17.0 -j1, watchdog + memory guard.
# Usage: bash build.sh <run dir containing zl4-8dfb1d2.tar>
set -euo pipefail
R=$1; cd "$R"
Z=$ZIG
rev=8dfb1d20ee5b20cb7aab4a92bc64242b7d6afd81
exec > >(tee -a "$R/build.log") 2>&1
echo "== build start $(date -Is)"
uname -a; cat /proc/sys/kernel/random/boot_id
[[ $(uname -r) == 6.18.68-061868-generic ]]
[[ $(cat /proc/sys/kernel/random/boot_id) == ee87f85e-cbb3-4693-b763-9cfcd5366afc ]]
[[ $("$Z" version) == 0.17.0 ]]
sha256sum zl4-8dfb1d2.tar
python3 -c 'import tarfile,sys; t=tarfile.open(sys.argv[1]); print("tar-commit", t.pax_headers.get("comment"))' zl4-8dfb1d2.tar
free -m
avail=$(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo)
(( avail >= 1500 )) || { echo "PREFLIGHT FAIL MemAvailable=${avail}MiB < 1500"; exit 3; }
mkdir src.d && tar -C src.d -xf zl4-8dfb1d2.tar && mv src.d/src tree && rmdir src.d
cd tree
# memory guard: log every 5 s; kill the build if MemAvailable < 350 MiB
( while sleep 5; do a=$(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo); echo "$(date +%T) avail=${a}MiB" >> "$R/mem.log";
    if (( a < 350 )); then echo "MEMORY GUARD: avail=${a}MiB, killing zig" | tee -a "$R/mem.log"; pkill -u "$(id -u)" -f "$Z" || true; fi; done ) &
guard=$!
trap 'kill $guard 2>/dev/null || true' EXIT
t0=$(date +%s)
rc=0
timeout -k 10 1200 "$Z" build -j1 --release -Dtarget=aarch64-linux -Dcpu=baseline \
  -Dcommit="${rev:0:12}" --prefix "$R/build/lab" || rc=$?
echo "build rc=$rc secs=$(( $(date +%s) - t0 ))"
free -m
[[ $rc == 0 ]] || exit $rc
B=$R/build/lab/bin/zl4
sha256sum "$B" | tee "$R/binary.sha256"
file "$B" || true
"$B" -V | tee "$R/binary.version"
echo "== build end $(date -Is)"
