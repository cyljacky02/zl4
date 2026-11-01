#!/usr/bin/env bash
# Emit pre-optimization (--verbose-llvm-ir) and post-optimization (-femit-llvm-ir)
# LLVM IR with debug info for one zl4 artifact, from the scratch copy.
# Usage: build_ir.sh <artifact-name>
set -u
SRC=${SRC:?set SRC to a zl4 tree that builds on Zig 0.17.0}
OUT=${OUT:?set OUT to a scratch directory holding opts/ (copy this directory)}
OPTS=$OUT/opts
GC=$OUT/gcache
ZIG=${ZIG:-zig}
name=$1
IR="-fno-emit-bin -femit-llvm-ir=$OUT/ir/$name.post.ll --verbose-llvm-ir=$OUT/ir/$name.pre.ll"
COMMON="-target x86_64-linux -fno-strip --cache-dir $OUT/cache/$name --global-cache-dir $GC"
mkdir -p "$OUT/ir" "$OUT/log"
cd "$SRC" || exit 1
exe() { # opts-file optimize
  $ZIG build-exe $COMMON -O "$2" $IR --name zl4 --dep build_options -Mroot=src/main.zig -Mbuild_options="$OPTS/$1"
}
tst() { # opts-file [filter]
  if [ $# -ge 2 ]; then
    $ZIG test $COMMON -O ReleaseFast $IR --test-no-exec --test-filter "$2" --dep build_options -Mroot=src/main.zig -Mbuild_options="$OPTS/$1"
  else
    $ZIG test $COMMON -O ReleaseFast $IR --test-no-exec --dep build_options -Mroot=src/main.zig -Mbuild_options="$OPTS/$1"
  fi
}
start=$(date +%s)
case "$name" in
  exe-default)   exe b-4-0.zig ReleaseFast ;;
  exe-zc8)       exe b-8-0.zig ReleaseFast ;;
  exe-ev256)     exe b-4-256.zig ReleaseFast ;;
  exe-mask)      exe b-mask-4.zig ReleaseFast ;;
  exe-safe)      exe b-4-0.zig ReleaseSafe ;;
  bench-exe)     cd bench && $ZIG build-exe bench.zig $COMMON -O ReleaseFast $IR ;;
  analyzer-exe)  $ZIG build-exe $COMMON -O ReleaseFast $IR --name evidence-tool --dep evidence -Mroot=bench/evidence.zig -Mevidence=src/evidence.zig ;;
  sockmap-bench-exe) cd bench && $ZIG build-exe sockmap_bench.zig $COMMON -O ReleaseFast $IR ;;
  sockmap-probe-exe) cd bench && $ZIG build-exe sockmap_probe.zig $COMMON -O ReleaseFast $IR ;;
  t-yml-worker-4) tst options-4.zig worker.test. ;;
  t-yml-worker-8) tst options-8.zig worker.test. ;;
  t-yml-mask-4)  tst options-mask-4.zig 'slot-use mask' ;;
  t-yml-mask-8)  tst options-mask-8.zig 'slot-use mask' ;;
  t-bench)       $ZIG test bench/bench.zig $COMMON -O ReleaseFast $IR --test-no-exec ;;
  t-vstore)      $ZIG test bench/validation_store.zig $COMMON -O ReleaseFast $IR --test-no-exec ;;
  t-main-4-0)    tst b-4-0.zig ;;
  t-main-4-256)  tst b-4-256.zig ;;
  t-main-8-0)    tst b-8-0.zig ;;
  t-main-8-256)  tst b-8-256.zig ;;
  t-main-mask-4) tst b-mask-4.zig ;;
  t-main-mask-8) tst b-mask-8.zig ;;
  t-evidence)    $ZIG test src/evidence.zig $COMMON -O ReleaseFast $IR --test-no-exec ;;
  t-req-evidence) $ZIG test bench/request_evidence.zig $COMMON -O ReleaseFast $IR --test-no-exec ;;
  t-req-payload) $ZIG test bench/request_payload.zig $COMMON -O ReleaseFast $IR --test-no-exec ;;
  t-vmanifest)   $ZIG test bench/validation_manifest.zig $COMMON -O ReleaseFast $IR --test-no-exec ;;
  t-analyzer)    $ZIG test $COMMON -O ReleaseFast $IR --test-no-exec --dep evidence -Mroot=bench/evidence.zig -Mevidence=src/evidence.zig ;;
  *) echo "unknown artifact $name"; exit 2 ;;
esac
rc=$?
echo "artifact=$name rc=$rc secs=$(( $(date +%s) - start ))"
exit $rc
