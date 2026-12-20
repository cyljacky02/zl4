#!/usr/bin/env bash
# Self-test of the release gate, through its one entry point:
#   python3 .github/release-gate.py <manifest> <candidate> <revision> <version> <evidence-dir>
# Each case builds an evidence directory of attempt records, changes one thing,
# and requires the gate's exit status and its ::error:: lines exactly. The
# fixtures are synthetic: they check what the gate accepts and rejects, not the
# proxy. The live Process / Wire receipt is produced by .github/wire-lane.sh
# (#192). The canary has a deliberately wrong expectation and must fail alone.
set -euo pipefail
export LC_ALL=C

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failed="$work/failed"
: > "$failed"

rev=0123456789abcdef0123456789abcdef01234567
version=1.0.0-beta.1
kernel=6.12.115+deb13.1-cloud-arm64
boot=7d8c4f7b-e26b-4c53-a16b-7c985cfe129b

# A candidate: an ELF header for aarch64 (e_machine 0xb7) or x86_64 (0x3e),
# then bytes that make its digest its own.
candidate() { # path, machine byte (b7 | 3e), salt
  printf '\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x'"$2"'\x00%s' "$3" > "$1"
}

manifest() {
  printf '%s\n' '# synthetic lab manifest' \
    "target	aarch64	 -Dtarget=aarch64-linux.5.10...7.2-musl" \
    'lane	6.12.115' \
    'case	udp	exact-recipient	PASS' \
    'case	tcp	bytes-and-eof	PASS' \
    'case	control	planted-wrong-recipient	FAIL wrong-recipient'
}

live="$here/../docs/research/data/2026-12-20-release-gate"
# Use the peer observations from a real good attempt, not an invented summary.
attempt() { # file, suite, case, outcome line, sha
  local file=$1 suite=$2 case=$3 outcome=$4 sha=$5
  {
    echo 'zl4-wire-attempt 1'
    echo "suite $suite"
    echo "case $case"
    echo 'attempt 1'
    echo "revision $rev"
    echo "binary-sha256 $sha"
    echo "version zl4 $version (${rev:0:12}) -Dtarget=aarch64-linux.5.10...7.2-musl"
    echo 'arch aarch64'
    echo "kernel $kernel"
    echo "boot-id $boot"
    echo 'policy uid=501 cap_eff=0000000000000000 no_new_privs=1 io_uring_disabled=0 netns=net:[4026532300] init_netns=net:[4026531840]'
    sed -n '/^workload /,/^outcome /{ /^outcome /!p; }' "$live/live/evidence/6.12.115/$suite.$case.1.log"
    echo "outcome $outcome"
    echo 'end'
  } > "$file"
}

seal() { # lane directory: SHA256SUMS over every attempt, written last
  (cd "$1" && sha256sum -- *.log > SHA256SUMS)
}

# A known good receipt for the synthetic manifest and candidate.
good() { # root
  local root=$1 sha lane
  mkdir -p "$root/evidence/6.12.115"
  manifest > "$root/manifest.tsv"
  candidate "$root/zl4" b7 good
  sha=$(sha256sum "$root/zl4" | cut -d' ' -f1)
  lane="$root/evidence/6.12.115"
  attempt "$lane/udp.exact-recipient.1.log" udp exact-recipient PASS "$sha"
  attempt "$lane/tcp.bytes-and-eof.1.log" tcp bytes-and-eof PASS "$sha"
  attempt "$lane/control.planted-wrong-recipient.1.log" control planted-wrong-recipient 'FAIL wrong-recipient' "$sha"
  seal "$lane"
}

report() { # name, problems
  if [ -z "$2" ]; then echo "ok   $1"; else echo "FAIL $1: $2"; sed 's/^/     /' "$3"; echo "$1" >> "$failed"; fi
}

# name, expected exit, the ::error:: lines exactly (newline-separated; {lane}
# is the lane directory), then a mutation script run in the case root.
case_() {
  local name=$1 want=$2 errors=$3 mutate=$4 root="$work/$1" got=0 problem=''
  mkdir -p "$root"
  good "$root"
  (cd "$root" && lane="$root/evidence/6.12.115" sha=$(sha256sum zl4 | cut -d' ' -f1) && eval "$mutate")
  python3 "$here/release-gate.py" "$root/manifest.tsv" "$root/zl4" "$rev" "$version" "$root/evidence" \
    > "$root/out.txt" 2>&1 || got=$?
  [ "$got" = "$want" ] || problem="exit $got, wanted $want"
  errors=${errors//\{lane\}/$root/evidence/6.12.115}
  errors=${errors//\{sha\}/$(sha256sum "$root/zl4" | cut -d' ' -f1)}
  errors=${errors//\{old\}/$(printf '\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\xb7\x00good' | sha256sum | cut -d' ' -f1)}
  if [ "$(grep '^::error::' "$root/out.txt" || true)" != "$errors" ]; then
    problem="$problem ::error:: lines are not exactly: ${errors//$'\n'/ then }"
  fi
  report "$name" "$problem" "$root/out.txt"
}

case_ reversed-product-policy 1 '::error::malformed manifest row 4: case	udp	exact-recipient	FAIL wrong-recipient' \
  'sed -i "4s/PASS/FAIL wrong-recipient/" manifest.tsv; sed -i "s/^outcome PASS/outcome FAIL wrong-recipient/" "$lane/udp.exact-recipient.1.log"; seal "$lane"'
case_ reversed-control-policy 1 '::error::malformed manifest row 6: case	control	planted-wrong-recipient	PASS' \
  'sed -i "6s/FAIL wrong-recipient/PASS/" manifest.tsv; sed -i "s/^outcome FAIL wrong-recipient/outcome PASS/" "$lane/control.planted-wrong-recipient.1.log"; seal "$lane"'
case_ known-good 0 '' ':'
case_ negative-counter 1 \
  '::error::6.12.115 udp/exact-recipient attempt 1: observations do not establish PASS' \
  'sed -i "s/metric zl4_udp_packets_up 16/metric zl4_udp_packets_up -1/" "$lane/udp.exact-recipient.1.log"; seal "$lane"'
case_ pressure-not-established 1 \
  '::error::6.12.115 udp/established-under-port-exhaustion attempt 1: observations do not establish PASS' \
  'printf "case\tudp\testablished-under-port-exhaustion\tPASS\n" >> manifest.tsv; attempt "$lane/udp.established-under-port-exhaustion.1.log" udp established-under-port-exhaustion PASS "$sha"; sed -i "s/probe=EAGAIN/probe=EPERM/" "$lane/udp.established-under-port-exhaustion.1.log"; seal "$lane"'
case_ ambiguous-policy 1 \
  '::error::6.12.115 udp/exact-recipient attempt 1: malformed runtime policy' \
  'sed -i "s/uid=501/uid=0 uid=501/" "$lane/udp.exact-recipient.1.log"; seal "$lane"'
case_ no-witness 1 \
  '::error::6.12.115 udp/exact-recipient attempt 1: observations do not establish PASS' \
  'sed -i "/^observe /d" "$lane/udp.exact-recipient.1.log"; seal "$lane"'
case_ failed-proxy 1 \
  '::error::6.12.115 tcp/bytes-and-eof attempt 1: observations do not establish PASS' \
  'sed -i "s/proxy-exit 0/proxy-exit -9/" "$lane/tcp.bytes-and-eof.1.log"; seal "$lane"'
case_ unexercised 1 \
  '::error::6.12.115 udp/exact-recipient attempt 1: observations do not establish PASS' \
  'sed -i "s/^workload .*/workload sent=0/" "$lane/udp.exact-recipient.1.log"; seal "$lane"'
case_ altered-peer 1 \
  '::error::6.12.115 udp/exact-recipient attempt 1: observations do not establish PASS' \
  'sed -i "s/^observe udp-a 0:8:/observe udp-a None:8:/" "$lane/udp.exact-recipient.1.log"; seal "$lane"'
case_ unknown-observation 1 \
  '::error::6.12.115 tcp/bytes-and-eof attempt 1: observations do not establish PASS' \
  'sed -i "/^outcome/i observe harness-exception error" "$lane/tcp.bytes-and-eof.1.log"; seal "$lane"'
case_ false-control 1 \
  '::error::6.12.115 control/planted-wrong-recipient attempt 1: observations do not establish FAIL wrong-recipient' \
  'sed -i "s/^observe udp-b .*/observe udp-b/" "$lane/control.planted-wrong-recipient.1.log"; seal "$lane"'
# The product case delivered to the wrong peer: a genuine negative outcome,
# attributed to its lane, suite, case and attempt.
case_ wrong-recipient-outcome 1 \
  '::error::6.12.115 udp/exact-recipient attempt 1: FAIL wrong-recipient, expected PASS' \
  'attempt "$lane/udp.exact-recipient.1.log" udp exact-recipient "FAIL wrong-recipient" "$sha"; seal "$lane"'

# Correct aggregate counts, wrong identities: three attempts, as the manifest
# has three cases, but one names a case the manifest does not.
case_ renamed-case-same-count 1 \
  '::error::6.12.115 tcp/bytes-only attempt 1: the manifest names no case tcp/bytes-only
::error::6.12.115 tcp/bytes-and-eof: no attempt' \
  'mv "$lane/tcp.bytes-and-eof.1.log" "$lane/tcp.bytes-only.1.log"; sed -i "s/^case bytes-and-eof/case bytes-only/" "$lane/tcp.bytes-only.1.log"; seal "$lane"'
case_ missing-case 1 '::error::6.12.115 tcp/bytes-and-eof: no attempt' \
  'rm "$lane/tcp.bytes-and-eof.1.log"; seal "$lane"'
# A record filed under one case that names another: the same case twice.
case_ duplicated-case 1 \
  '::error::6.12.115 tcp/bytes-and-eof attempt 1: the record names udp/exact-recipient attempt 1' \
  'cp "$lane/udp.exact-recipient.1.log" "$lane/tcp.bytes-and-eof.1.log"; seal "$lane"'
case_ duplicated-manifest-case 1 '::error::the manifest names case udp/exact-recipient twice' \
  'printf "case\tudp\texact-recipient\tPASS\n" >> manifest.tsv'
case_ missing-lane 1 '::error::6.18.60: no evidence for this lane' \
  'printf "lane\t6.18.60\n" >> manifest.tsv'
case_ extra-lane 1 '::error::the evidence holds a lane the manifest does not name: 6.18.60' \
  'cp -r evidence/6.12.115 evidence/6.18.60'
# Every retained attempt counts: a pass on retry does not hide a failure.
case_ failed-retry-retained 1 \
  '::error::6.12.115 udp/exact-recipient attempt 2: FAIL missing-reply, expected PASS' \
  'attempt "$lane/udp.exact-recipient.2.log" udp exact-recipient "FAIL missing-reply" "$sha"; sed -i "s/^attempt 1$/attempt 2/" "$lane/udp.exact-recipient.2.log"; seal "$lane"'
# A planted control whose observer saw nothing: the gate cannot trust the case.
case_ blind-control 1 \
  '::error::6.12.115 control/planted-wrong-recipient attempt 1: PASS, expected FAIL wrong-recipient' \
  'attempt "$lane/control.planted-wrong-recipient.1.log" control planted-wrong-recipient PASS "$sha"; seal "$lane"'
case_ skipped-case 1 '::error::6.12.115 tcp/bytes-and-eof attempt 1: skipped a required case' \
  'attempt "$lane/tcp.bytes-and-eof.1.log" tcp bytes-and-eof SKIP "$sha"; seal "$lane"'
case_ unknown-outcome 1 '::error::6.12.115 tcp/bytes-and-eof attempt 1: unknown outcome: FAIL flaky' \
  'attempt "$lane/tcp.bytes-and-eof.1.log" tcp bytes-and-eof "FAIL flaky" "$sha"; seal "$lane"'
# A writer that died: a record cut off mid-row, sealed as it was.
case_ truncated-attempt 1 \
  '::error::6.12.115 udp/exact-recipient attempt 1: the attempt is incomplete: it does not end with its end line' \
  'head -c 300 "$lane/udp.exact-recipient.1.log" > t && mv t "$lane/udp.exact-recipient.1.log"; seal "$lane"'
# A writer that died before sealing the lane.
case_ unsealed-lane 1 \
  "::error::6.12.115: the lane's SHA256SUMS could not be read: {lane}/SHA256SUMS: No such file or directory" \
  'rm "$lane/SHA256SUMS"'
case_ unsealed-attempt 1 '::error::6.12.115: tcp.bytes-and-eof.2.log is not in SHA256SUMS' \
  'attempt "$lane/tcp.bytes-and-eof.2.log" tcp bytes-and-eof PASS "$sha"'
case_ altered-after-seal 1 '::error::6.12.115 udp.exact-recipient.1.log: does not match SHA256SUMS' \
  'sed -i "s/^outcome .*/outcome PASS/; s/udp-a 0:8/udp-a 0:7/" "$lane/udp.exact-recipient.1.log"'
case_ unreadable-attempt 1 \
  '::error::6.12.115 udp.exact-recipient.1.log: the attempt could not be read: {lane}/udp.exact-recipient.1.log: No such file or directory' \
  'rm "$lane/udp.exact-recipient.1.log"; ln -s nowhere "$lane/udp.exact-recipient.1.log"'
case_ unreadable-manifest 1 "::error::the manifest could not be read: $work/unreadable-manifest/manifest.tsv: Is a directory" \
  'rm manifest.tsv; mkdir manifest.tsv'
case_ truncated-manifest 1 "::error::the manifest's last row is cut off: $work/truncated-manifest/manifest.tsv" \
  'printf "case\tudp\textra\tPASS" >> manifest.tsv'
case_ malformed-manifest 1 '::error::malformed manifest row 7: case	udp	new	MAYBE' \
  'printf "case\tudp\tnew\tMAYBE\n" >> manifest.tsv'
# Build and boot identity: the binary, its identity, the architecture, the
# kernel and the boot of every attempt.
case_ stale-binary 1 \
  '::error::6.12.115 udp/exact-recipient attempt 1: ran binary 0000000000000000000000000000000000000000000000000000000000000000, not the candidate {sha}' \
  'attempt "$lane/udp.exact-recipient.1.log" udp exact-recipient PASS 0000000000000000000000000000000000000000000000000000000000000000; seal "$lane"'
case_ rebuilt-candidate 1 \
  '::error::6.12.115 control/planted-wrong-recipient attempt 1: ran binary {old}, not the candidate {sha}
::error::6.12.115 tcp/bytes-and-eof attempt 1: ran binary {old}, not the candidate {sha}
::error::6.12.115 udp/exact-recipient attempt 1: ran binary {old}, not the candidate {sha}' \
  'candidate zl4 b7 rebuilt'
case_ x86_64-candidate 1 "::error::the candidate is built for x86_64, not the manifest's aarch64" \
  'candidate zl4 3e good'
case_ non-default-build 1 \
  "::error::6.12.115 tcp/bytes-and-eof attempt 1: the binary identified itself as 'zl4 $version (${rev:0:12}) -Dexperimental-zc-slots=8 -Dtarget=aarch64-linux.5.10...7.2-musl', not 'zl4 $version (${rev:0:12}) -Dtarget=aarch64-linux.5.10...7.2-musl'" \
  'sed -i "s/^version \(.*)\) /version \1 -Dexperimental-zc-slots=8 /" "$lane/tcp.bytes-and-eof.1.log"; seal "$lane"'
case_ wrong-kernel 1 \
  '::error::6.12.115 tcp/bytes-and-eof attempt 1: booted kernel 6.18.68-061868-generic, not lane 6.12.115
::error::6.12.115: attempts come from 1 boots and 2 kernels, not one' \
  'sed -i "s/^kernel .*/kernel 6.18.68-061868-generic/" "$lane/tcp.bytes-and-eof.1.log"; seal "$lane"'
case_ two-boots 1 '::error::6.12.115: attempts come from 2 boots and 1 kernels, not one' \
  'sed -i "s/^boot-id .*/boot-id ee87f85e-cbb3-4693-b763-9cfcd5366afc/" "$lane/tcp.bytes-and-eof.1.log"; seal "$lane"'
case_ wrong-arch-attempt 1 '::error::6.12.115 tcp/bytes-and-eof attempt 1: ran on x86_64, not aarch64' \
  'sed -i "s/^arch .*/arch x86_64/" "$lane/tcp.bytes-and-eof.1.log"; seal "$lane"'
case_ root-proxy 1 '::error::6.12.115 tcp/bytes-and-eof attempt 1: the proxy ran as root' \
  'sed -i "s/uid=501/uid=0/" "$lane/tcp.bytes-and-eof.1.log"; seal "$lane"'
case_ shared-netns 1 '::error::6.12.115 tcp/bytes-and-eof attempt 1: the case did not run in its own network namespace' \
  'sed -i "s/netns=net:\[4026532300\]/netns=net:[4026531840]/" "$lane/tcp.bytes-and-eof.1.log"; seal "$lane"'
# A historical receipt names another revision: a recount of it is not a
# release of this one.
historical() {
  local root="$work/historical-receipt" got=0 problem=''
  mkdir -p "$root"
  good "$root"
  python3 "$here/release-gate.py" "$root/manifest.tsv" "$root/zl4" fedcba9876543210fedcba9876543210fedcba98 \
    "$version" "$root/evidence" > "$root/out.txt" 2>&1 || got=$?
  [ "$got" = 1 ] || problem="exit $got, wanted 1"
  [ "$(grep -c "ran revision $rev, not fedcba98" "$root/out.txt")" = 3 ] || problem="$problem not every attempt rejected for its revision"
  report historical-receipt "$problem" "$root/out.txt"
}
historical

# The live receipt of #192, captured from a guest, is historical here: the
# binary that made it is not in the repository. However it is recounted, it
# cannot qualify another binary, even of its own revision; and the genuine
# negative outcome captured with it stays a failure of its product cases.
live_rev=ad7362ad4833714fa026d8434e8de3ffe1858e09
live_sha=31e3a39d5b4699f8ef536cb57a37d6a679d16632afff369959bd97521d459b4c
captured() { # name, evidence, then the lines the output must hold exactly
  local name=$1 evidence=$2 root="$work/$1" got=0 problem=''
  shift 2
  mkdir -p "$root"
  candidate "$root/zl4" b7 another-build
  python3 "$here/release-gate.py" "$live/lab-6.12.115.tsv" "$root/zl4" "$live_rev" "$version" "$evidence" \
    > "$root/out.txt" 2>&1 || got=$?
  [ "$got" = 1 ] || problem="exit $got, wanted 1"
  if [ "$(grep '^::error::' "$root/out.txt" | grep -v 'not the candidate' || true)" != "$(printf '%s\n' "$@" | sed '/^$/d')" ]; then
    problem="$problem ::error:: lines other than the candidate's are not exactly: $*"
  fi
  [ "$(grep -c "ran binary [0-9a-f]*, not the candidate" "$root/out.txt")" = "$(ls "$evidence"/6.12.115/*.log | wc -l)" ] \
    || problem="$problem not every attempt rejected for its binary"
  report "$name" "$problem" "$root/out.txt"
}
captured captured-live-receipt "$live/live/evidence" ''
captured captured-defective-binary "$live/live/neg-mutant" \
  '::error::6.12.115 control/planted-missing-pressure attempt 1: observations do not establish FAIL missing-pressure' \
  '::error::6.12.115 control/planted-wrong-recipient attempt 1: observations do not establish FAIL wrong-recipient' \
  '::error::6.12.115 udp/established-under-port-exhaustion attempt 1: FAIL altered-payload, expected PASS' \
  '::error::6.12.115 udp/exact-recipient attempt 1: FAIL altered-payload, expected PASS'
grep -q "binary-sha256 $live_sha" "$live/live/evidence/6.12.115/udp.exact-recipient.1.log" \
  || { echo "FAIL captured-live-receipt: the receipt does not name $live_sha"; echo captured-identity >> "$failed"; }

if [ "${RELEASE_GATE_TEST_CANARY-}" = 1 ]; then
  case_ canary 0 '' 'rm "$lane/udp.exact-recipient.1.log"; seal "$lane"'
fi
if [ -s "$failed" ]; then
  echo "::error::release-gate-test.sh: $(wc -l < "$failed") case(s) failed: $(paste -sd ' ' "$failed")"
  exit 1
fi
