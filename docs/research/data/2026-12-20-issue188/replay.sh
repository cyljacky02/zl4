#!/usr/bin/env bash
# Run from a fresh, writable copy of the source in the disposable guest.
# $1 = commit ID. No install or host changes.
set -euo pipefail
id=$1
lock=/tmp/zl4-167-timing.lock
case $(uname -r) in
  6.12.115+deb13.1-cloud-arm64) Z=~/z167-lab/zig-aarch64-linux-0.17.0/zig;;
  6.18.68-061868-generic) Z=~/w/zig-aarch64-linux-0.17.0/zig;;
  *) exit 2;;
esac
uname -a
read boot < /proc/sys/kernel/random/boot_id
printf 'boot=%s commit=%s\n' "$boot" "$id"
[[ $("$Z" version) == 0.17.0 ]]
"$Z" fmt --check src/udp.zig src/metrics.zig src/worker.zig src/sys.zig
mkdir "run-$id"
out="$PWD/run-$id"
sha256sum test/wire/udp_{accounting,local_refusals}.{py,sh}
(
  flock -s -w 900 9
  timeout 300 "$Z" build -j2 --release -Dcommit="$id" --prefix "$out"
  opts=$(python3 -c 'import pathlib,sys;print(next(p for p in pathlib.Path(".zig-cache/o").glob("*/options.zig") if "("+sys.argv[1]+")" in p.read_text()))' "$id")
  timeout 180 "$Z" test -j2 --dep build_options -Mroot=src/main.zig -Mbuild_options="$opts" \
    --test-filter udp. --test-filter UDP --test-filter 'final counters log' --test-filter 'Stats stays' \
    --test-filter 'a session teardown' --test-filter 'a session is freed' --test-filter 'return receive' \
    --test-no-exec -femit-bin="$out/udp-suite"
  mkdir "$out/mutant"
  cp -r src build.zig build.zig.zon "$out/mutant/"
  cd "$out/mutant"
  python3 -I -c 'from pathlib import Path
p=Path("src/udp.zig")
s=p.read_text()
old="if (cqe.res == expected) return work.local_completed.inc();"
assert s.count(old)==1
p.write_text(s.replace(old, "if (cqe.res < 0) work.local_completed.inc();\n    " + old))'
  timeout 300 "$Z" build -j2 --release -Dcommit="$id-mutant"
) 9>"$lock"
sha256sum "$out/bin/zl4" "$out/udp-suite" "$out/mutant/zig-out/bin/zl4"
(
  flock -w 900 9
  sudo -n timeout -k 5 120 unshare -n --fork bash -ec '
    [[ $(readlink /proc/self/ns/net) != $(readlink /proc/1/ns/net) ]]
    ip link set lo up
    exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs "$1"
  ' _ "$out/udp-suite"
  for case in cohort fail_up fail_down unreachable local_connect delayed kernel unknown; do
    printf 'case=%s\n' "$case"
    bash test/wire/udp_accounting.sh "$out/bin/zl4" "$out/results.jsonl" "$case"
  done
  bash test/wire/udp_local_refusals.sh "$out/bin/zl4" "$out/refusals.jsonl"
  if bash test/wire/udp_accounting.sh "$out/mutant/zig-out/bin/zl4" "$out/mutant.jsonl" fail_up; then
    exit 1
  fi
  python3 -I -c 'import sys,json; r=json.load(open(sys.argv[1])); assert "udp_local_completed" in r["error"] and "expected 2, got 3" in r["error"], r["error"]' "$out/mutant.jsonl"
  printf 'all cases passed; false completion mutant rejected\n'
) 9>"$lock"
