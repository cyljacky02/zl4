#!/bin/bash
# Builds what the arm64 environments of #193 run, in a disposable arm64 guest: each binary once, from `git archive <commit>`,
# with the commands of the contract. Every other guest gets a copy, not a build.
#
#   build.sh ZIG SOURCE.tar COMMIT OUT_DIR [ADAPTER.diff]
#
# OUT_DIR gets zl4 or, with the diff (docs/research/data/2026-12-22-issue172-tip/movement-test-adapter.diff), zl4-adapter.
set -euo pipefail
zig=$1 tar=$(realpath "$2") commit=$3 out=$4 diff=${5:+$(realpath "$5")}
[[ $commit =~ ^[0-9a-f]{40}$ ]]
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
mkdir -p "$t/src" "$out"; out=$(realpath "$out"); tar -xf "$tar" -C "$t/src"; cd "$t/src"
name=zl4
if [ -n "$diff" ]; then name=zl4-adapter; patch -p1 --no-backup-if-mismatch < "$diff"; fi
ZIG_GLOBAL_CACHE_DIR=$t/global "$zig" build -j1 --release -Dtarget=aarch64-linux -Dcpu=baseline+lse -Dcommit="$commit" --cache-dir "$t/local" --prefix "$t/out"
[ ! -e "$out/$name" ]
install -m 755 "$t/out/bin/zl4" "$out/$name"
sha256sum "$out/$name"; "$out/$name" -V
