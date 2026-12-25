#!/usr/bin/env bash
# Self-test of the release gate, through its one entry point:
#   python3 .github/release-gate.py <manifest> <candidate> <revision> <version> <evidence-dir>
# Each case builds an evidence directory of attempt records, changes one thing,
# and requires the gate's exit status and its ::error:: lines exactly. The
# fixtures are synthetic: they check what the gate accepts and rejects, not the
# proxy. The live Process / Wire receipt is produced by .github/wire-lane.sh
# (#192). The canary has a deliberately wrong expectation and must fail alone.
#
# The fixtures spell out the cases the gate requires, rather than read them
# from where it does: dropping one from the policy fails here. The kernel lanes
# are synthetic as well, two of them, in a copy of test.yml: a release's own is
# one (ADR-0027), and `own-lanes` below spells it out.
set -euo pipefail
export LC_ALL=C

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failed="$work/failed"
: > "$failed"

rev=0123456789abcdef0123456789abcdef01234567
version=1.0.0-beta.1
# The records of a lane in the gate's order, which is by file name.
records='control.planted-absent-workload control.planted-altered-payload control.planted-missing-pressure
control.planted-wrong-recipient tcp.bytes-and-eof udp.established-under-port-exhaustion udp.exact-recipient'

# A candidate: an ELF header for aarch64 (e_machine 0xb7) or x86_64 (0x3e),
# then bytes that make its digest its own.
candidate() { # path, machine byte (b7 | 3e), salt
  printf '\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x'"$2"'\x00%s' "$3" > "$1"
}

manifest() {
  printf '%s\n' '# synthetic lab manifest' \
    "target	aarch64	 -Dtarget=aarch64-linux.5.10...7.2-musl" \
    'lane	6.12.115' \
    'lane	6.18.60' \
    'case	udp	exact-recipient	PASS' \
    'case	tcp	bytes-and-eof	PASS' \
    'case	udp	established-under-port-exhaustion	PASS' \
    'case	control	planted-wrong-recipient	FAIL wrong-recipient' \
    'case	control	planted-altered-payload	FAIL altered-payload' \
    'case	control	planted-missing-pressure	FAIL missing-pressure' \
    'case	control	planted-absent-workload	FAIL absent-workload'
}

live="$here/release-gate-test"
# Use the peer observations from a real good attempt, not an invented summary.
attempt() { # file in its lane's directory, suite, case, outcome line, sha
  local file=$1 suite=$2 case=$3 outcome=$4 sha=$5 kernel boot
  case $file in
    */6.12.115/*) kernel=6.12.115+deb13.1-cloud-arm64 boot=7d8c4f7b-e26b-4c53-a16b-7c985cfe129b ;;
    */6.18.60/*) kernel=6.18.60-061860-generic boot=ee87f85e-cbb3-4693-b763-9cfcd5366afc ;;
    *) echo "attempt: no lane in $file" >&2; return 1 ;;
  esac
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
    sed -n '/^workload /,/^outcome /{ /^outcome /!p; }' "$live/evidence/6.12.115/$suite.$case.1.log"
    echo "outcome $outcome"
    echo 'end'
  } > "$file"
}

seal() { # lane directory: SHA256SUMS over every attempt, written last
  (cd "$1" && sha256sum -- *.log > SHA256SUMS)
}

# A known good receipt for the synthetic manifest and candidate.
good() { # root
  local root=$1 sha lane record case outcome
  mkdir -p "$root/evidence"
  manifest > "$root/manifest.tsv"
  candidate "$root/zl4" b7 good
  sha=$(sha256sum "$root/zl4" | cut -d' ' -f1)
  for lane in "$root/evidence/6.12.115" "$root/evidence/6.18.60"; do
    mkdir "$lane"
    for record in $records; do
      case=${record#*.} outcome=PASS
      case $case in planted-*) outcome="FAIL ${case#planted-}" ;; esac
      attempt "$lane/$record.1.log" "${record%%.*}" "$case" "$outcome" "$sha"
    done
    seal "$lane"
  done
}

# For a mutation: the first lane's records become the archive's own, as the
# proxy's peers wrote them in the guest. Only what names the build is
# relabelled, because the binary is not in the repository.
archived() { # evidence directory under $live
  local record
  for record in $records; do
    sed -e "s/^revision .*/revision $rev/" -e "s/^binary-sha256 .*/binary-sha256 $sha/" \
      -e "s/^version zl4 [^ ]* ([0-9a-f]*)/version zl4 $version (${rev:0:12})/" \
      "$live/$1/6.12.115/$record.1.log" > "$lane/$record.1.log"
  done
  seal "$lane"
}

# For a mutation: these cases leave the manifest and every lane's evidence
# together, resealed, so that what remains is consistent and passes.
drop() { # <suite>.<case>...
  local record lane
  for record; do
    grep -v "^case	${record%%.*}	${record#*.}	" manifest.tsv > m
    mv m manifest.tsv
    for lane in evidence/*; do rm "$lane/$record".*.log; done
  done
  for lane in evidence/*; do seal "$lane"; done
}

# For a mutation: the wrong-recipient control becomes another case, in the
# manifest and in every lane's evidence.
refile() { # suite, case, outcome
  local lane was=control.planted-wrong-recipient
  sed -i "s/^case	${was/./	}	.*/case	$1	$2	$3/" manifest.tsv
  for lane in evidence/*; do
    sed -i "s/^suite .*/suite $1/; s/^case .*/case $2/; s/^outcome .*/outcome $3/" "$lane/$was.1.log"
    mv "$lane/$was.1.log" "$lane/$1.$2.1.log"
    seal "$lane"
  done
}

# For a mutation: run this case with its own copy of the gate and of the
# files it reads what a release requires from, to edit.
own_gate() {
  mkdir -p .github/workflows
  cp "$here/release-gate.py" "$here/wire_case.py" "$here/self-tests.sh" .github/
  sed 's/^\( *kernel: \)\[runner, .*\]$/\1[runner, 6.12.115, 6.18.60]/' "$here/workflows/test.yml" > .github/workflows/test.yml
}

report() { # name, problems
  if [ -z "$2" ]; then echo "ok   $1"; else echo "FAIL $1: $2"; sed 's/^/     /' "$3"; echo "$1" >> "$failed"; fi
}

# name, expected exit, the ::error:: lines exactly (newline-separated; {lane}
# is the first lane's directory), then a mutation script run in the case root.
case_() {
  local name=$1 want=$2 errors=$3 mutate=$4 root="$work/$1" got=0 problem=''
  local gate="$root/.github/release-gate.py"
  mkdir -p "$root"
  good "$root"
  (cd "$root" && own_gate)
  (cd "$root" && lane="$root/evidence/6.12.115" sha=$(sha256sum zl4 | cut -d' ' -f1) && eval "$mutate")
  python3 "$gate" "$root/manifest.tsv" "$root/zl4" "$rev" "$version" "$root/evidence" \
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

case_ reversed-product-policy 1 '::error::malformed manifest row 5: case	udp	exact-recipient	FAIL wrong-recipient' \
  'sed -i "5s/PASS/FAIL wrong-recipient/" manifest.tsv; sed -i "s/^outcome PASS/outcome FAIL wrong-recipient/" "$lane/udp.exact-recipient.1.log"; seal "$lane"'
case_ reversed-control-policy 1 '::error::malformed manifest row 8: case	control	planted-wrong-recipient	PASS' \
  'sed -i "8s/FAIL wrong-recipient/PASS/" manifest.tsv; sed -i "s/^outcome FAIL wrong-recipient/outcome PASS/" "$lane/control.planted-wrong-recipient.1.log"; seal "$lane"'
case_ known-good 0 '' ':'
case_ negative-counter 1 \
  '::error::6.12.115 udp/exact-recipient attempt 1: observations do not establish PASS' \
  'sed -i "s/metric zl4_udp_packets_up 16/metric zl4_udp_packets_up -1/" "$lane/udp.exact-recipient.1.log"; seal "$lane"'
case_ pressure-not-established 1 \
  '::error::6.12.115 udp/established-under-port-exhaustion attempt 1: observations do not establish PASS' \
  'sed -i "s/probe=EAGAIN/probe=EPERM/" "$lane/udp.established-under-port-exhaustion.1.log"; seal "$lane"'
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

# Genuine process-level outcomes, filed under one build: a sound proxy's
# records pass; those of a proxy built with a one-byte relay defect fail for
# what its peers received, and those of a harness that ran out of descriptors
# fail too. wire-lane.sh had exited 0 over all three. Archived aarch64
# evidence, relabelled: it checks the gate and authorizes nothing.
case_ archived-sound-proxy 0 '' 'archived evidence'
case_ archived-defective-proxy 1 \
  '::error::6.12.115 control/planted-missing-pressure attempt 1: observations do not establish FAIL missing-pressure
::error::6.12.115 control/planted-wrong-recipient attempt 1: observations do not establish FAIL wrong-recipient
::error::6.12.115 udp/established-under-port-exhaustion attempt 1: FAIL altered-payload, expected PASS
::error::6.12.115 udp/exact-recipient attempt 1: FAIL altered-payload, expected PASS' \
  'archived neg-mutant'
case_ archived-failed-harness 1 \
  '::error::6.12.115 udp/established-under-port-exhaustion attempt 1: FAIL harness-error, expected PASS' \
  'archived neg-nofile'

# Correct aggregate counts, wrong identities: as many attempts as the manifest
# has cases, but one names a case the manifest does not.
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
  'rm -r evidence/6.18.60'
case_ extra-lane 1 '::error::the evidence holds a lane the manifest does not name: 6.18.68' \
  'cp -r evidence/6.12.115 evidence/6.18.68'

# What a release requires is not the manifest's to decide: each of these
# receipts is complete and passes by the rows its manifest has left.
for control in wrong-recipient altered-payload missing-pressure absent-workload; do
  case_ "dropped-control-$control" 1 \
    "::error::the manifest does not name the required case control/planted-$control" \
    "drop control.planted-$control"
done
case_ dropped-controls 1 \
  '::error::the manifest does not name the required case control/planted-absent-workload
::error::the manifest does not name the required case control/planted-altered-payload
::error::the manifest does not name the required case control/planted-missing-pressure
::error::the manifest does not name the required case control/planted-wrong-recipient' \
  'drop control.planted-absent-workload control.planted-altered-payload control.planted-missing-pressure control.planted-wrong-recipient'
case_ dropped-suite-tcp 1 \
  '::error::the manifest names no case of the required suite tcp
::error::the manifest does not name the required case tcp/bytes-and-eof' \
  'drop tcp.bytes-and-eof'
case_ dropped-suite-udp 1 \
  '::error::the manifest names no case of the required suite udp
::error::the manifest does not name the required case udp/established-under-port-exhaustion
::error::the manifest does not name the required case udp/exact-recipient' \
  'drop udp.exact-recipient udp.established-under-port-exhaustion'
case_ dropped-case 1 \
  '::error::the manifest does not name the required case udp/established-under-port-exhaustion' \
  'drop udp.established-under-port-exhaustion'
case_ dropped-lane 1 '::error::the manifest does not name the required kernel lane 6.18.60' \
  'sed -i "/^lane	6.18.60$/d" manifest.tsv; rm -r evidence/6.18.60'
case_ substituted-lane 1 \
  '::error::the manifest does not name the required kernel lane 6.18.60
::error::the manifest names lane 6.18.68, which test.yml does not boot' \
  'sed -i "s/^lane	6.18.60$/lane	6.18.68/" manifest.tsv; mv evidence/6.18.60 evidence/6.18.68
   sed -i "s/^kernel .*/kernel 6.18.68-061868-generic/" evidence/6.18.68/*.log; seal evidence/6.18.68'
# As many rows and attempts, one control under another name or in another suite.
case_ renamed-control 1 \
  '::error::the manifest does not name the required case control/planted-wrong-recipient
::error::the manifest names control/planted-duplicate, which wire_case.py does not run
::error::6.12.115 control/planted-duplicate attempt 1: observations do not establish FAIL duplicate
::error::6.18.60 control/planted-duplicate attempt 1: observations do not establish FAIL duplicate' \
  'refile control planted-duplicate "FAIL duplicate"'
case_ reclassified-control 1 \
  '::error::the manifest does not name the required case control/planted-wrong-recipient
::error::the manifest names udp/planted-wrong-recipient, which wire_case.py does not run
::error::6.12.115 udp/planted-wrong-recipient attempt 1: observations do not establish PASS
::error::6.18.60 udp/planted-wrong-recipient attempt 1: observations do not establish PASS' \
  'refile udp planted-wrong-recipient PASS'

# Nor is it any other one file's: an edit to the workflow's kernels or to the
# producer's cases that the manifest does not share fails, and the suites and
# controls the gate names stay required when both others drop them.
case_ own-gate-known-good 0 '' own_gate
case_ workflow-drops-lane 1 '::error::the manifest names lane 6.18.60, which test.yml does not boot' \
  'own_gate; sed -i "s/kernel: \[runner, 6.12.115, 6.18.60\]/kernel: [runner, 6.12.115]/" .github/workflows/test.yml'
case_ workflow-kernels-unreadable 1 \
  "::error::test.yml's kernel matrix could not be read: $work/workflow-kernels-unreadable/.github/workflows/test.yml" \
  'own_gate; sed -i "s/kernel: \[runner, 6.12.115, 6.18.60\]/kernel: \${{ fromJSON(inputs.kernels) }}/" .github/workflows/test.yml'
case_ workflow-missing 1 \
  "::error::test.yml could not be read: $work/workflow-missing/.github/workflows/test.yml: No such file or directory" \
  'own_gate; rm .github/workflows/test.yml'
case_ producer-drops-control 1 \
  '::error::the manifest names control/planted-altered-payload, which wire_case.py does not run' \
  'own_gate; sed -i "/^ *\"control\/planted-altered-payload\",$/d" .github/wire_case.py'
case_ producer-cases-unreadable 1 \
  "::error::wire_case.py's cases could not be read: $work/producer-cases-unreadable/.github/wire_case.py" \
  'own_gate; sed -i "s/^CASES = /ALL = /" .github/wire_case.py'
case_ control-dropped-twice 1 \
  '::error::the manifest does not name the required case control/planted-altered-payload' \
  'own_gate; sed -i "/^ *\"control\/planted-altered-payload\",$/d" .github/wire_case.py; drop control.planted-altered-payload'
case_ suite-dropped-twice 1 '::error::the manifest names no case of the required suite tcp' \
  'own_gate; sed -i "/^ *\"tcp\/bytes-and-eof\",$/d" .github/wire_case.py; drop tcp.bytes-and-eof'
# These self-tests are what fails when the workflow's kernels and the manifest
# drop the same lane together, so the gate requires the job that runs them, as
# it is: in no matrix, on no condition, and running every one of them.
case_ self-tests-job-missing 1 "::error::test.yml has no job self-tests" \
  'own_gate; sed -i "/^  self-tests:$/,/^$/d" .github/workflows/test.yml'
case_ self-tests-job-conditional 1 \
  "::error::test.yml's job self-tests is not the one the gate requires, from: if: github.event_name == 'workflow_dispatch'" \
  'own_gate; sed -i "/^  self-tests:$/a\    if: github.event_name == '"'workflow_dispatch'"'" .github/workflows/test.yml'
case_ self-tests-job-tolerated 1 \
  "::error::test.yml's job self-tests is not the one the gate requires, from: continue-on-error: true" \
  'own_gate; sed -i "/^  self-tests:$/a\    continue-on-error: true" .github/workflows/test.yml'
case_ self-tests-step-missing 1 \
  "::error::test.yml's job self-tests is not the one the gate requires, from: its end" \
  'own_gate; sed -i "/^        run: bash .github\/self-tests.sh$/d" .github/workflows/test.yml'
case_ self-tests-step-tolerated 1 \
  "::error::test.yml's job self-tests is not the one the gate requires, from: run: bash .github/self-tests.sh || true" \
  'own_gate; sed -i "s/^\(        run: bash .github\/self-tests.sh\)$/\1 || true/" .github/workflows/test.yml'
for t in account-lane-test.sh archive-release-test.sh release-gate-test.sh wire-lane-test.sh; do
  case_ "self-test-dropped-$t" 1 "::error::self-tests.sh does not run $t" \
    "own_gate; sed -i '/^self_test $t/d' .github/self-tests.sh"
done
case_ self-test-canary-dropped 1 "::error::self-tests.sh does not run release-gate-test.sh with its canary RELEASE_GATE_TEST_CANARY" \
  'own_gate; sed -i "s/^self_test release-gate-test.sh .*/self_test release-gate-test.sh/" .github/self-tests.sh'
case_ self-tests-missing 1 \
  "::error::self-tests.sh could not be read: $work/self-tests-missing/.github/self-tests.sh: No such file or directory" \
  'own_gate; rm .github/self-tests.sh'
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
# A LEAK is no outcome of a wire attempt, alone or after a PASS; and a FAIL
# fails here though its proxy exited 0 and its lane was sealed.
case_ leak-outcome 1 '::error::6.12.115 tcp/bytes-and-eof attempt 1: unknown outcome: LEAK' \
  'attempt "$lane/tcp.bytes-and-eof.1.log" tcp bytes-and-eof LEAK "$sha"; seal "$lane"'
case_ leak-after-pass 1 '::error::6.12.115 tcp/bytes-and-eof attempt 1: malformed attempt: unexpected line: outcome LEAK' \
  'sed -i "/^outcome PASS/a outcome LEAK" "$lane/tcp.bytes-and-eof.1.log"; seal "$lane"'
case_ zero-exit-fail 1 '::error::6.12.115 tcp/bytes-and-eof attempt 1: FAIL missing-reply, expected PASS' \
  'attempt "$lane/tcp.bytes-and-eof.1.log" tcp bytes-and-eof "FAIL missing-reply" "$sha"
   grep -qx "observe proxy-exit 0" "$lane/tcp.bytes-and-eof.1.log"; seal "$lane"'
# A writer that died: what wire_case.py had written by then, or a record cut
# off mid-row, sealed as it was; or its last write never renamed into place.
case_ failed-writer 1 \
  '::error::6.12.115 udp/exact-recipient attempt 1: the attempt is incomplete: it does not end with its end line' \
  '{ echo "incomplete udp/exact-recipient attempt 1 revision $rev"; grep "^observe " "$lane/udp.exact-recipient.1.log"; } > t
   mv t "$lane/udp.exact-recipient.1.log"; seal "$lane"'
case_ failed-writer-leftover 1 '::error::6.12.115: udp.exact-recipient.1.log.tmp is not in SHA256SUMS' \
  'head -c 300 "$lane/udp.exact-recipient.1.log" > "$lane/udp.exact-recipient.1.log.tmp"'
case_ truncated-attempt 1 \
  '::error::6.12.115 udp/exact-recipient attempt 1: the attempt is incomplete: it does not end with its end line' \
  'head -c 300 "$lane/udp.exact-recipient.1.log" > t && mv t "$lane/udp.exact-recipient.1.log"; seal "$lane"'
# A writer that died before sealing the lane.
case_ unsealed-lane 1 \
  "::error::6.12.115: the lane's SHA256SUMS could not be read: {lane}/SHA256SUMS: No such file or directory" \
  'rm "$lane/SHA256SUMS"'
# A seal cut off mid-row; at a row boundary, with and without the record it
# lost; and before its first row.
case_ truncated-seal 1 '::error::6.12.115: SHA256SUMS is cut off' \
  'head -c -10 "$lane/SHA256SUMS" > t; mv t "$lane/SHA256SUMS"'
case_ truncated-seal-whole-rows 1 \
  '::error::6.12.115: udp.exact-recipient.1.log is not in SHA256SUMS
::error::6.12.115 udp/exact-recipient: no attempt' \
  'sed -i "\$d" "$lane/SHA256SUMS"'
case_ truncated-lane 1 '::error::6.12.115 udp/exact-recipient: no attempt' \
  'sed -i "\$d" "$lane/SHA256SUMS"; rm "$lane/udp.exact-recipient.1.log"'
case_ empty-seal 1 \
  "$(for r in $records; do echo "::error::6.12.115: $r.1.log is not in SHA256SUMS"; done
     manifest | sed -n 's/^case	\([^	]*\)	\([^	]*\)	.*/::error::6.12.115 \1\/\2: no attempt/p')" \
  ': > "$lane/SHA256SUMS"'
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
case_ malformed-manifest 1 '::error::malformed manifest row 12: case	udp	new	MAYBE' \
  'printf "case\tudp\tnew\tMAYBE\n" >> manifest.tsv'
# Build and boot identity: the binary, its identity, the architecture, the
# kernel and the boot of every attempt.
case_ stale-binary 1 \
  '::error::6.12.115 udp/exact-recipient attempt 1: ran binary 0000000000000000000000000000000000000000000000000000000000000000, not the candidate {sha}' \
  'attempt "$lane/udp.exact-recipient.1.log" udp exact-recipient PASS 0000000000000000000000000000000000000000000000000000000000000000; seal "$lane"'
case_ rebuilt-candidate 1 \
  "$(for l in 6.12.115 6.18.60; do for r in $records; do
       echo "::error::$l ${r/./\/} attempt 1: ran binary {old}, not the candidate {sha}"; done; done)" \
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
  [ "$(grep -c "ran revision $rev, not fedcba98" "$root/out.txt")" = 14 ] || problem="$problem not every attempt rejected for its revision"
  report historical-receipt "$problem" "$root/out.txt"
}
historical

# The live receipt of #192, captured from a guest, is historical here: the
# binary that made it is not in the repository. However it is recounted, it
# cannot qualify another binary, even of its own revision. These records are
# byte for byte what the guest wrote, so both receipts fail for their binary
# and their missing lane whatever their outcomes: captured-defective-binary
# shows only that the defective proxy's outcomes are reported besides. That
# those outcomes alone fail the gate is archived-defective-proxy, above.
live_rev=ad7362ad4833714fa026d8434e8de3ffe1858e09
live_sha=31e3a39d5b4699f8ef536cb57a37d6a679d16632afff369959bd97521d459b4c
captured() { # name, evidence, then the lines the output must hold exactly
  local name=$1 evidence=$2 root="$work/$1" got=0 problem=''
  shift 2
  mkdir -p "$root"
  candidate "$root/zl4" b7 another-build
  (cd "$root" && own_gate)
  python3 "$root/.github/release-gate.py" "$live/lab-6.12.115.tsv" "$root/zl4" "$live_rev" "$version" "$evidence" \
    > "$root/out.txt" 2>&1 || got=$?
  [ "$got" = 1 ] || problem="exit $got, wanted 1"
  if [ "$(grep '^::error::' "$root/out.txt" | grep -v 'not the candidate' || true)" != "$(printf '%s\n' "$@" | sed '/^$/d')" ]; then
    problem="$problem ::error:: lines other than the candidate's are not exactly: $*"
  fi
  [ "$(grep -c "ran binary [0-9a-f]*, not the candidate" "$root/out.txt")" = "$(ls "$evidence"/6.12.115/*.log | wc -l)" ] \
    || problem="$problem not every attempt rejected for its binary"
  report "$name" "$problem" "$root/out.txt"
}
# Its lab manifest names the one kernel that guest boots, so it could not
# qualify a release of its own binary either.
one_lane='::error::the manifest does not name the required kernel lane 6.18.60'
captured captured-live-receipt "$live/evidence" "$one_lane"
captured captured-defective-binary "$live/neg-mutant" "$one_lane" \
  '::error::6.12.115 control/planted-missing-pressure attempt 1: observations do not establish FAIL missing-pressure' \
  '::error::6.12.115 control/planted-wrong-recipient attempt 1: observations do not establish FAIL wrong-recipient' \
  '::error::6.12.115 udp/established-under-port-exhaustion attempt 1: FAIL altered-payload, expected PASS' \
  '::error::6.12.115 udp/exact-recipient attempt 1: FAIL altered-payload, expected PASS'
grep -q "binary-sha256 $live_sha" "$live/evidence/6.12.115/udp.exact-recipient.1.log" \
  || { echo "FAIL captured-live-receipt: the receipt does not name $live_sha"; echo captured-identity >> "$failed"; }

# What a release does require, spelled out: the one kernel of ADR-0027, in the
# workflow that boots it and in the manifest alike.
lanes=$(sed -n 's/^lane	//p' "$here/release-evidence.tsv" | paste -sd ' ')
matrix=$(sed -n 's/^ *kernel: \[runner, \(.*\)\]$/\1/p' "$here/workflows/test.yml")
problem=
[ "$lanes" = 7.3.11 ] && [ "$matrix" = 7.3.11 ] || problem="the manifest has '$lanes', test.yml '$matrix', wanted 7.3.11 alone"
report own-lanes "$problem" /dev/null

if [ "${RELEASE_GATE_TEST_CANARY-}" = 1 ]; then
  case_ canary 0 '' 'rm "$lane/udp.exact-recipient.1.log"; seal "$lane"'
fi
if [ -s "$failed" ]; then
  echo "::error::release-gate-test.sh: $(wc -l < "$failed") case(s) failed: $(paste -sd ' ' "$failed")"
  exit 1
fi
