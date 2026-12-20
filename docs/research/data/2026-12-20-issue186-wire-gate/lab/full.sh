#!/usr/bin/env bash
# full.sh RUNDIR : the whole #186 matrix in one guest, from a directory made by prepare.sh
# and built by guest-build.sh. The gate's own controls first, then every build: wire and
# refusal, then pressure. Each step holds the lab's exclusive lock, one at a time (no nesting).
set -uo pipefail
R=$1; cd "$R"
lock() { flock -x -w 1200 /tmp/zl4-167-timing.lock "$@"; }
echo "# $(uname -a)"; echo "# boot_id $(cat /proc/sys/kernel/random/boot_id)"; echo "# python $(python3 --version)"
sha256sum wire/*.py wire/*.sh lab/*
builds=${BUILDS:-dfde24a dba2290 293dd2f trial}
for b in $builds; do sha256sum "$b/zig-out/bin/zl4"; done
rm -rf selftest; mkdir -p selftest out
lock python3 wire/udp_reply_identity_selftest.py "$R/selftest" 2>&1 | grep -v '^\s*$' | cut -c1-400
for b in $builds; do
  for phases in wire,refusal pressure; do
    name=${phases%%,*}
    lock env GATE_TMP="$R/tmp" bash wire/udp_reply_identity.sh "$b/zig-out/bin/zl4" \
      "out/$b-$(uname -r)-$name.jsonl" --label "$b" --expect-version "($b)" --phases "$phases" \
      --budget 600 > "out/$name-$b.log" 2>&1
    tail -1 "out/$name-$b.log"
  done
done
