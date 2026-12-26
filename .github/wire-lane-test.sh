#!/usr/bin/env bash
# Exercise failure propagation at the producer boundary without privileges.
# A failed setup must retain earlier attempts but invalidate their seal.
set -Eeuo pipefail
# A command that fails outside an explicit check ends this test: name it, and
# show what it wrote, since most of them write to a log.
unexpected() { # line, command
  if [ "$BASH_SUBSHELL" != 0 ]; then return; fi
  if [ -s "${work-}/log" ]; then sed 's/::error::/error: /' "$work/log"; fi
  echo "::error::wire-lane-test.sh: line $1 failed: ${2%%$'\n'*}"
}
trap 'unexpected "$LINENO" "$BASH_COMMAND" >&2' ERR
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
mkdir bin evidence evidence/6.12.115
printf '#!/bin/bash\nexit 71\n' > bin/sudo
chmod +x bin/sudo
cp "$here/release-gate-test/evidence/6.12.115/udp.exact-recipient.1.log" evidence/6.12.115/
(cd evidence/6.12.115 && sha256sum -- *.log > SHA256SUMS && cp SHA256SUMS ../../original)
# Also intercept the root-only timeout adapter if tests run as root locally.
cp bin/sudo bin/timeout
if PATH="$work/bin:$PATH" bash "$here/wire-lane.sh" "$here/release-evidence.tsv" /bin/false \
    0123456789abcdef0123456789abcdef01234567 6.12.115 evidence 501 1000 > log 2>&1; then
  echo '::error::wire setup failed but producer passed'; exit 1
fi
grep -q 'udp/exact-recipient attempt 2 did not complete' log
(cd evidence/6.12.115 && sha256sum -c ../../original)
if [ -e evidence/6.12.115/SHA256SUMS ]; then
  echo '::error::failed attempt left a usable seal over an earlier success'; exit 1
fi
echo 'ok   failed attempt left previous evidence intact but unsealed'

# The producer's exit status decides nothing, and its records everything. In
# place of the namespace and wire_case.py, `sudo` files the archive's real
# record of the case, relabelled as this build's, and then does what $FAULT
# says. The real wire-lane.sh seals the lanes and the real gate reads them.
# Archived aarch64 evidence: this authorizes nothing.
export RAW="$here/release-gate-test"
REAL_SHA256SUM=$(command -v sha256sum)
export REAL_SHA256SUM
rev=0123456789abcdef0123456789abcdef01234567
printf '\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\xb7\x00fixture' > candidate
# Two synthetic lanes, one of them sound, in the manifest and in a copy of the
# gate and what it reads; a release's own is one (release-gate-test.sh, own-lanes).
sed -e 's/^target	.*/target	aarch64	 -Dtarget=aarch64-linux.5.10...7.2-musl/' \
  -e '/^lane	/d' -e '/^target	/a lane	6.12.115\nlane	6.18.60' "$here/release-evidence.tsv" > manifest.tsv
mkdir -p gate/workflows
cp "$here"/{release-gate.py,wire_case.py,self-tests.sh} gate/
sed 's/^\( *kernel: \)\[runner, .*\]$/\1[runner, 6.12.115, 6.18.60]/' "$here/workflows/test.yml" > gate/workflows/test.yml
cat > bin/sudo <<'EOF'
#!/bin/bash
set -euo pipefail
args=("${@: -6}") # wire_case.py's: candidate, suite, case, attempt, revision, record
suite=${args[1]} case=${args[2]} revision=${args[4]} record=${args[5]}
lane=$(basename "$(dirname "$record")")
from=evidence
if [ "$FAULT" = defective-proxy ]; then from=neg-mutant; fi
sha=$("$REAL_SHA256SUM" "${args[0]}" | cut -d' ' -f1)
sed -e "s/^revision .*/revision $revision/" -e "s/^binary-sha256 .*/binary-sha256 $sha/" \
  -e "s/^version zl4 [^ ]* ([0-9a-f]*)/version zl4 1.0.0-beta.1 (${revision:0:12})/" \
  -e "s/^kernel .*/kernel $lane-fixture/" "$RAW/$from/6.12.115/$suite.$case.1.log" > "$record"
if [ "$suite/$case" = tcp/bytes-and-eof ]; then
  case $FAULT in
    leak) sed -i 's/^outcome .*/outcome LEAK/' "$record" ;;
    failed-writer) head -c 700 "$record" > "$record.tmp"; mv "$record.tmp" "$record"; exit 1 ;;
  esac
fi
EOF
cp bin/sudo bin/timeout
cat > bin/sha256sum <<'EOF'
#!/bin/bash
# The seal's writer: a full disk cuts it off when $FAULT says so.
if [ "$FAULT" != failed-seal ]; then exec "$REAL_SHA256SUM" "$@"; fi
"$REAL_SHA256SUM" "$@" | head -c 200
exit 1
EOF
chmod +x bin/sha256sum
wire() { # fault, wire-lane.sh's exit status on 6.12.115, then the gate's ::error:: lines exactly
  local fault=$1 want=$2 errors=$3 dir="wire-$1" lane_fault lane_want got gate=0 gate_want=1
  # 6.18.60 is sound: each fault is in 6.12.115 alone.
  for lane in 6.18.60 6.12.115; do
    lane_fault=none lane_want=0 got=0
    if [ "$lane" = 6.12.115 ]; then lane_fault=$fault lane_want=$want; fi
    FAULT=$lane_fault PATH="$work/bin:$PATH" bash "$here/wire-lane.sh" \
      manifest.tsv candidate "$rev" "$lane" "$dir" 501 1000 > wire.log 2>&1 || got=$?
    if [ "$got" != "$lane_want" ]; then
      cat wire.log; echo "::error::$fault: wire-lane.sh exited $got on $lane, not $lane_want"; exit 1
    fi
  done
  if [ -z "$errors" ]; then gate_want=0; fi
  python3 gate/release-gate.py manifest.tsv candidate "$rev" 1.0.0-beta.1 "$dir" > gate.log 2>&1 || gate=$?
  if [ "$gate" != "$gate_want" ] || [ "$(grep '^::error::' gate.log || true)" != "$errors" ]; then
    cat gate.log; echo "::error::$fault: the gate exited $gate, not $gate_want with exactly: $errors"; exit 1
  fi
  echo "ok   $fault: wire-lane.sh exits $want, the gate $gate"
}
unsealed() {
  echo "::error::6.12.115: the lane's SHA256SUMS could not be read: $1/6.12.115/SHA256SUMS: No such file or directory"
}
wire sound-proxy 0 ''
wire defective-proxy 0 '::error::6.12.115 control/planted-missing-pressure attempt 1: observations do not establish FAIL missing-pressure
::error::6.12.115 control/planted-wrong-recipient attempt 1: observations do not establish FAIL wrong-recipient
::error::6.12.115 udp/established-under-port-exhaustion attempt 1: FAIL altered-payload, expected PASS
::error::6.12.115 udp/exact-recipient attempt 1: FAIL altered-payload, expected PASS'
wire leak 0 '::error::6.12.115 tcp/bytes-and-eof attempt 1: unknown outcome: LEAK'
wire failed-writer 1 "$(unsealed wire-failed-writer)"
wire failed-seal 1 "$(unsealed wire-failed-seal)"

# A name the producer has no case for runs nothing, rather than another case
# under that name. The gate requires the manifest to name exactly its cases.
if python3 "$here/wire_case.py" /bin/false udp no-such-case 1 0123456789abcdef0123456789abcdef01234567 \
    unknown.log > log 2>&1 || [ "$(cat log)" != 'wire_case.py: no case udp/no-such-case' ] || [ -e unknown.log ]; then
  cat log
  echo '::error::the producer ran a case it does not have'; exit 1
fi
echo 'ok   a case the producer does not have is refused'
