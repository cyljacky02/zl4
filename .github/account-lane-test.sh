#!/usr/bin/env bash
# Self-test of the complete accounting protocol, through account-lane.sh <dir>
# and account-lane.sh required <log>: synthetic fixtures, and one lane captured
# from real Zig 0.17 output (account-lane-test/). Temporary checkouts replace
# only the Linux lane adapter with a local exec; these filesystem/executable
# fixtures do not establish kernel coverage. The canary has a deliberately
# wrong expectation and must fail alone (#113).
set -euo pipefail
export LC_ALL=C

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
allow='sys.test.static napi (6.13)'

base_log() {
  cat <<'EOF'
== test
1/4 worker.test.evidence only...SKIP
2/4 sys.test.dynamic napi...OK
3/4 sys.test.static napi (6.13)...SKIP
4/4 sys.test.check prints first...[error] a line the test printed
OK
2 passed; 2 skipped; 0 failed.
== test-zc-slots-8
1/4 worker.test.evidence only...OK
2/4 sys.test.dynamic napi...OK
3/4 sys.test.static napi (6.13)...SKIP
4/4 sys.test.check prints first...OK
3 passed; 1 skipped; 0 failed.
EOF
}

# Pipelines run case_ in subshells: keep failed case names in a file (#113).
failed="$work/failed"
: > "$failed"
report() { # name, problems (none when it passed), the module's output
  if [ -z "$2" ]; then
    echo "ok   $1"
  else
    echo "FAIL $1: $2"
    sed 's/^/     /' "$3"
    echo "$1" >> "$failed"
  fi
}
# A problem unless the output's ::error:: lines are exactly these: any other
# would blame the wrong thing (#119).
exact_errors() { # the module's output, the lines, newline-separated
  if [ "$(grep '^::error::' "$1")" != "$2" ]; then
    echo " ::error:: lines are not exactly: ${2//$'\n'/ then }"
  fi
}
# A test binary that prints <binary>.output, on stderr as Zig's test
# binaries report.
stand_in() { # binary
  printf '#!/usr/bin/env bash\ncat "$0.output" >&2\n' > "$1"
  chmod +x "$1"
}

case_() { # name, expected exit (0 pass / 1 fail), kernel; suite output on stdin
  local name=$1 want=$2 kernel=$3 root="$work/$1" got=0 problem=''
  local dir="$root/artifacts" cache="$root/cache"
  mkdir -p "$root/.github" "$cache/o/a" "$cache/o/b" "$dir"
  cp "$here/account-lane.sh" "$root/.github/"
  # The whole expected set: one build-disabled skip, and every occurrence of
  # the test the 6.12 kernel line must skip.
  printf '# synthetic\ntest\tworker.test.evidence only\n*\t%s\t6.12\n' "$allow" > "$root/expected.tsv"
  cat > "$root/.github/lane.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [ -f .github/lane-fails ]; then
  "$@"
  echo 'local lane adapter failed after output'
  exit 71
fi
exec "$@"
EOF
  chmod +x "$root/.github/lane.sh"
  cat > "$dir/all-suites.log" <<'EOF'
Build Summary: 4/4 steps succeeded; 5/8 tests passed; 3 skipped
+- run test test 2 pass, 2 skip (4 total)
+- run test test-zc-slots-8 3 pass, 1 skip (4 total)
EOF
  # Turn fixture suite output into real executable files at the existing
  # cache-shaped paths; account-lane owns discovery and replay framing.
  awk -v a="$cache/o/a/test.output" -v b="$cache/o/b/test-zc-slots-8.output" '
    /^== / { out = ($2 == "test" ? a : b); next }
    { print > out }'
  stand_in "$cache/o/a/test"
  stand_in "$cache/o/b/test-zc-slots-8"
  # Summary fixtures are independent of the replay output, never totals
  # supplied to the checker. Each case exercises the same public command.
  # A diagnostic must appear in the output. errors, where set, are its
  # ::error:: lines exactly: any other would blame the wrong thing (#119).
  # verdict, where set, is a line the output must hold whole, and
  # step_summary the whole step summary the module writes.
  local diagnostic='' errors='' verdict='' step_summary='' before_replay=0 at_replay=0
  case "$name" in
    floor-clean)
      verdict='Run directly: 8 tests, 3 skips; 1 build-disabled, 2 allowed for this kernel line.'
      step_summary=$(printf '%s\n' '### All suites, 6.12.115, debug' '' \
        'Build Summary: 4/4 steps succeeded; 5/8 tests passed; 3 skipped' '' "$verdict" '' \
        '          2 sys.test.static napi (6.13)' '          1 worker.test.evidence only')
      ;;
    inventory-missing)
      rm "$cache/o/b/test-zc-slots-8"
      diagnostic='1 test binaries for 2 suites'
      before_replay=1
      ;;
    inventory-extra)
      mkdir -p "$cache/o/extra"
      printf '#!/usr/bin/env bash\nexit 0\n' > "$cache/o/extra/test"
      chmod +x "$cache/o/extra/test"
      diagnostic='3 test binaries for 2 suites'
      before_replay=1
      ;;
    executable-filtering)
      mkdir -p "$cache/o/directory/test" "$cache/o/nonexec" "$cache/o/objects"
      printf 'not an executable suite\n' > "$cache/o/nonexec/test"
      chmod -x "$cache/o/nonexec/test"
      printf '#!/usr/bin/env bash\necho POISON; exit 99\n' > "$cache/o/objects/test-zc-slots-8.o"
      cp "$cache/o/objects/test-zc-slots-8.o" "$cache/o/objects/test-unrelated"
      chmod +x "$cache/o/objects/"*
      ;;
    replay-failure)
      echo 'exit 23' >> "$cache/o/a/test"
      diagnostic='a suite failed when run directly on this lane'
      at_replay=1
      ;;
    adapter-failure)
      touch "$root/.github/lane-fails"
      diagnostic='a suite failed when run directly on this lane'
      at_replay=1
      ;;
    unwritable-replay-log)
      # Every suite passes. A directory where the log goes cannot be
      # written by anyone, root included.
      mkdir "$dir/direct-lane.log"
      errors="::error::the direct run could not be recorded in $dir/direct-lane.log"
      at_replay=1
      ;;
    replay-failure-unwritable-log)
      echo 'exit 23' >> "$cache/o/a/test"
      mkdir "$dir/direct-lane.log"
      errors="::error::the direct run could not be recorded in $dir/direct-lane.log"
      errors+=$'\n::error::a suite failed when run directly on this lane'
      at_replay=1
      ;;
    partial-replay-log|replay-failure-partial-log)
      # Like GNU tee on a full disk: retain a prefix without a newline,
      # continue draining the suites, and report the recording failure.
      mkdir "$root/bin"
      cat > "$root/bin/tee" <<'EOF'
#!/usr/bin/env bash
head -c 12 > "$1"
cat > /dev/null
exit 1
EOF
      chmod +x "$root/bin/tee"
      errors="::error::the direct run could not be recorded in $dir/direct-lane.log"
      if [ "$name" = replay-failure-partial-log ]; then
        echo 'exit 23' >> "$cache/o/a/test"
        errors+=$'\n::error::a suite failed when run directly on this lane'
      fi
      at_replay=1
      ;;
    policy-read-failure)
      # Like an expected set whose storage fails mid-read, which no fixture
      # can make real storage do: its reader, awk or grep, prints every row,
      # which matches the replay, then exits 2 as both do on a read error.
      # It leaves expected.tsv.read behind, so the case cannot pass without
      # reading through it.
      mkdir "$root/bin"
      for tool in awk grep; do
        printf '#!/usr/bin/env bash\nif [ "${!#}" = "$EXPECTED_SKIPS" ]; then\n  touch "$EXPECTED_SKIPS.read"\n  %q "$@"\n  exit 2\nfi\nexec %q "$@"\n' \
          "$(command -v "$tool")" "$(command -v "$tool")" > "$root/bin/$tool"
        chmod +x "$root/bin/$tool"
      done
      errors="::error::the expected set could not be read from $root/expected.tsv into $dir/skips-policy.tsv"
      before_replay=1
      ;;
    empty-policy|missing-policy)
      # A lane with no skips. An expected set with no rows is its whole
      # expected set; one that cannot be read is not an empty one.
      printf '%s\n' 'Build Summary: 4/4 steps succeeded' \
        '+- run test test 4 pass (4 total)' \
        '+- run test test-zc-slots-8 4 pass (4 total)' > "$dir/all-suites.log"
      if [ "$name" = empty-policy ]; then
        printf '# no skips\n' > "$root/expected.tsv"
        verdict='Run directly: 8 tests, 0 skips; 0 build-disabled, 0 allowed for this kernel line.'
      else
        rm "$root/expected.tsv"
        errors="::error::the expected set could not be read from $root/expected.tsv into $dir/skips-policy.tsv"
        before_replay=1
      fi
      ;;
    unterminated-policy)
      # A last row without its newline is still a row.
      printf '%s' "$(cat "$root/expected.tsv")" > "$root/changed"
      mv "$root/changed" "$root/expected.tsv"
      verdict='Run directly: 8 tests, 3 skips; 1 build-disabled, 2 allowed for this kernel line.'
      ;;
    unwritable-counts)
      mkdir "$dir/all-suites-counts.txt"
      errors="::error::the summary counts could not be recorded in $dir/all-suites-counts.txt"
      before_replay=1
      ;;
    unnamed-summary)
      sed 's/run test test 2 pass/run test 2 pass/' "$dir/all-suites.log" > "$dir/changed"
      mv "$dir/changed" "$dir/all-suites.log"
      ;;
    skipped-differ)
      printf '%s\n' 'Build Summary: 4/4 steps succeeded' \
        '+- run test test 1 pass, 3 skip (4 total)' \
        '+- run test test-zc-slots-8 3 pass, 1 skip (4 total)' > "$dir/all-suites.log"
      diagnostic='in All suites, 8 and 4'
      ;;
    diagnostic-preamble)
      # Exact shape retained in CI run 41376816200: diagnostic headings
      # precede, and are not part of, the completed Build Summary section.
      {
        printf '%s\n' 'test' '+- run test test-zc-slots-4-slot-mask w' \
          '[error] a test intentionally printed a diagnostic' \
          'failed command: ./.zig-cache/o/example/test --listen=-' ''
        cat "$dir/all-suites.log"
      } > "$dir/changed"
      mv "$dir/changed" "$dir/all-suites.log"
      ;;
    reused-summary)
      # Zig's shapes for a step printed a second time, already counted.
      printf '%s\n' '|  +- run test test-zc-slots-8 (+1 more reused dependencies)' \
        '+- run test (reused)' >> "$dir/all-suites.log"
      ;;
    malformed-result) diagnostic='in All suites, 8 and 3' ;;
    large-allowance)
      # More than a pipe buffer after the first allowed test. A search that
      # exits at that match must not turn cut's SIGPIPE into "no suite ran it".
      awk '/^2 passed;/ {
             for (i = 5; i <= 4100; i++) printf "%d/4100 sys.test.padding %080d...OK\n", i, i
             print "4098 passed; 2 skipped; 0 failed."; next
           }
           { sub(/\/4 /, "/4100 "); print }' "$cache/o/a/test.output" > "$dir/changed"
      mv "$dir/changed" "$cache/o/a/test.output"
      printf '%s\n' 'Build Summary: 4/4 steps succeeded' \
        '+- run test test 4098 pass, 2 skip (4100 total)' \
        '+- run test test-zc-slots-8 3 pass, 1 skip (4 total)' > "$dir/all-suites.log"
      ;;
    unused-allowance) diagnostic='but no suite ran it' ;;
    malformed-expected-set)
      # Only two forms are rows: a build-disabled skip names its binary, and
      # a kernel line's allowance is * for every suite that ran the test.
      printf 'test\t%s\t6.12\n*\t%s\n' 'worker.test.evidence only' 'sys.test.dynamic napi' >> "$root/expected.tsv"
      errors="::error::a row of $root/expected.tsv with a kernel line must have binary *: worker.test.evidence only (test, 6.12)"
      errors+=$'\n'"::error::a row of $root/expected.tsv with binary * must name a kernel line: sys.test.dynamic napi"
      ;;
    default-cache) mv "$cache" "$root/.zig-cache" ;;
    missing-summary)
      rm "$dir/all-suites.log"
      diagnostic='::error::missing All suites log'
      before_replay=1
      ;;
    no-recognised-summary)
      echo 'Build Summary: no test results' > "$dir/all-suites.log"
      rm "$cache/o/a/test" "$cache/o/b/test-zc-slots-8"
      : > "$root/expected.tsv"
      diagnostic='::error::no recognised suites in All suites log'
      before_replay=1
      ;;
    missing-summary-header)
      grep -v '^Build Summary:' "$dir/all-suites.log" > "$dir/changed"
      mv "$dir/changed" "$dir/all-suites.log"
      diagnostic='::error::no recognised suites in All suites log'
      before_replay=1
      ;;
    diagnostic-only-summary)
      printf '%s\n' 'test' '+- run test test-zc-slots-4-slot-mask w' \
        '[error] a test intentionally printed a diagnostic' > "$dir/all-suites.log"
      diagnostic='::error::no recognised suites in All suites log'
      before_replay=1
      ;;
    malformed-summary)
      echo '+- run test broken two pass (2 total)' >> "$dir/all-suites.log"
      diagnostic='::error::malformed suite summary'
      before_replay=1
      ;;
    inconsistent-summary)
      sed 's/2 pass, 2 skip (4 total)/2 pass, 2 skip (5 total)/' "$dir/all-suites.log" > "$dir/changed"
      mv "$dir/changed" "$dir/all-suites.log"
      diagnostic='::error::inconsistent suite summary counts'
      before_replay=1
      ;;
    cached-summary)
      sed 's/(4 total)/(4 total) cached/' "$dir/all-suites.log" > "$dir/changed"
      mv "$dir/changed" "$dir/all-suites.log"
      diagnostic='a suite was reported from cache instead of run on this lane'
      before_replay=1
      ;;
    cached-without-counts)
      echo '+- run test test cached' >> "$dir/all-suites.log"
      diagnostic='a suite was reported from cache instead of run on this lane'
      before_replay=1
      ;;
    runner-clean|stale-allowance)
      printf '%s\n' 'Build Summary: 4/4 steps succeeded' \
        '+- run test test 3 pass, 1 skip (4 total)' \
        '+- run test test-zc-slots-8 4 pass (4 total)' > "$dir/all-suites.log"
      ;;
    unexpected-skip)
      printf '%s\n' 'Build Summary: 4/4 steps succeeded' \
        '+- run test test 1 pass, 3 skip (4 total)' \
        '+- run test test-zc-slots-8 3 pass, 1 skip (4 total)' > "$dir/all-suites.log"
      diagnostic='neither build-disabled nor allowed'
      ;;
    shared-unexpected-skip)
      printf '%s\n' 'Build Summary: 4/4 steps succeeded' \
        '+- run test test 1 pass, 3 skip (4 total)' \
        '+- run test test-zc-slots-8 2 pass, 2 skip (4 total)' > "$dir/all-suites.log"
      diagnostic='neither build-disabled nor allowed'
      ;;
    build-disabled-missing)
      printf '%s\n' 'Build Summary: 4/4 steps succeeded' \
        '+- run test test 3 pass, 1 skip (4 total)' \
        '+- run test test-zc-slots-8 3 pass, 1 skip (4 total)' > "$dir/all-suites.log"
      diagnostic='expected to skip'
      ;;
    totals-differ)
      printf '%s\n' 'Build Summary: 4/4 steps succeeded' \
        '+- run test test 3 pass, 2 skip (5 total)' \
        '+- run test test-zc-slots-8 3 pass, 1 skip (4 total)' > "$dir/all-suites.log"
      diagnostic='in All suites, 9 and 3'
      ;;
    allowance-on-wrong-line) diagnostic='neither build-disabled nor allowed' ;;
    unrecognised-result) diagnostic='no recognised result' ;;
  esac
  if [ "$name" = runner-clean ]; then
    verdict='Run directly: 8 tests, 1 skips; 1 build-disabled, 0 allowed for this kernel line.'
  fi
  if [ "$name" = stale-allowance ]; then diagnostic='expected to skip'; fi
  (
    cd "$root"
    # Each case has its own step summary: in CI, the self-test's step would
    # otherwise collect every case's.
    export LANE_KERNEL=$kernel EXPECTED_SKIPS="$root/expected.tsv" \
      ZIG_LOCAL_CACHE_DIR="$cache" PATH="$root/bin:$PATH" \
      GITHUB_STEP_SUMMARY="$root/step-summary.md" LANE_OPTIMIZE=debug
    if [ "$name" = default-cache ]; then unset ZIG_LOCAL_CACHE_DIR; fi
    if [ "$name" = relative-artifacts ]; then dir=artifacts; fi
    bash .github/account-lane.sh "$dir"
  ) > "$dir/out.txt" 2>&1 || got=1
  [ "$got" = "$want" ] || problem="exit $got, wanted $want"
  if [ -n "$diagnostic" ] && ! grep -Fq "$diagnostic" "$dir/out.txt"; then
    problem="$problem missing diagnostic: $diagnostic"
  fi
  if [ -n "$verdict" ] && ! grep -Fxq "$verdict" "$dir/out.txt"; then
    problem="$problem missing verdict: $verdict"
  fi
  if [ -n "$errors" ]; then
    problem+=$(exact_errors "$dir/out.txt" "$errors")
  fi
  # However the accounting ends, the step summary names the lane.
  if [ "$(head -n 1 "$root/step-summary.md" 2> /dev/null)" != "### All suites, $kernel, debug" ]; then
    problem="$problem step summary does not name the lane"
  fi
  if [ -n "$step_summary" ] && [ "$(cat "$root/step-summary.md")" != "$step_summary" ]; then
    problem="$problem step summary differs"
  fi
  if [ "$name" = policy-read-failure ] && [ ! -e "$root/expected.tsv.read" ]; then
    problem="$problem never read the expected set through the failing reader"
  fi
  if [ "$name" = replay-failure ] || [ "$name" = adapter-failure ]; then
    grep -Fq '== ' "$dir/direct-lane.log" || problem="$problem lost replay framing"
    grep -Fq '3 passed; 1 skipped; 0 failed.' "$dir/direct-lane.log" || problem="$problem did not retain/attempt the final suite"
    grep -Fq 'a line the test printed' "$dir/out.txt" || problem="$problem truncated failure output"
  fi
  if [ "$before_replay" = 1 ]; then
    if [ "$name" != unwritable-counts ]; then
      [ -f "$dir/all-suites-counts.txt" ] || problem="$problem missing summary counts artifact"
    fi
    [ ! -e "$dir/direct-lane.log" ] || problem="$problem replayed an invalid build"
    if [ "$name" != missing-summary ]; then
      [ -s "$dir/all-suites.log" ] || problem="$problem lost build log"
    fi
  fi
  if [ "$at_replay" = 1 ]; then
    [ ! -e "$dir/results.tsv" ] || problem="$problem ran the skip check after the replay failed"
  fi
  if [ "$before_replay" = 1 ] || [ "$at_replay" = 1 ]; then
    if grep -q '^Run directly: ' "$root/step-summary.md" 2> /dev/null; then
      problem="$problem step summary has a verdict the skip check never reached"
    fi
  else
    for artifact in all-suites-counts.txt skips-policy.tsv direct-lane.log results.tsv \
        skips-lane.tsv skips-expected.tsv skips-unexpected.tsv skips-missing.tsv; do
      [ -f "$dir/$artifact" ] || problem="$problem missing $artifact"
    done
    local said
    said=$(grep '^Run directly: ' "$dir/out.txt" || true)
    if [ -z "$said" ] || ! grep -Fxq "$said" "$root/step-summary.md" 2> /dev/null; then
      problem="$problem lost the checker's verdict from the step summary"
    fi
    grep -Fq 'a line the test printed' "$dir/direct-lane.log" || problem="$problem lost test output"
    # Once the replay succeeds, the step log holds the checker's diagnostics
    # and nothing else: not the replay, which is in direct-lane.log.
    if grep -qv -e '^::error::' -e '^Run directly: ' "$dir/out.txt"; then
      problem="$problem printed more than the checker's diagnostics"
    fi
  fi
  report "$name" "$problem" "$dir/out.txt"
}

# The Required steps' check reads one `zig test` log, as a step captured it
# through lane.sh. One test prints before its result, as worker tests do.
required_log() {
  cat <<'EOF'
# lane kernel: 6.12.115-0612115-generic (virtme-ng guest, 2 CPUs)
1/3 worker.test.ring setup...OK
2/3 worker.test.prints first...[warn ] a line the test printed
OK
3/3 metrics.test.mask scrape...OK
All 3 tests passed.
EOF
}
# name, expected exit, the output's ::error:: lines exactly, one argument
# each, ending in --, then the step's own arguments; the log on stdin. {log}
# is the log's path.
required_case() {
  local name=$1 want=$2 root="$work/required/$1" got=0 problem='' errors=''
  shift 2
  while [ "$1" != -- ]; do
    errors+="${1//\{log\}/$root/step.log}"$'\n'
    shift
  done
  shift
  mkdir -p "$root"
  cat > "$root/step.log"
  (
    # Required fixtures are not a lane's accounting: no expected set, no
    # lane, no step summary.
    unset LANE_KERNEL EXPECTED_SKIPS
    export GITHUB_STEP_SUMMARY="$root/step-summary.md"
    bash "$here/account-lane.sh" required "$root/step.log" "$@"
  ) > "$root/out.txt" 2>&1 || got=1
  [ "$got" = "$want" ] || problem="exit $got, wanted $want"
  problem+=$(exact_errors "$root/out.txt" "${errors%$'\n'}")
  [ ! -e "$root/step-summary.md" ] || problem="$problem wrote a step summary"
  report "$name" "$problem" "$root/out.txt"
}

# One lane as CI captured it from Zig 0.17, in account-lane-test/ (its
# README says where from). The direct run is split back into the suites that
# printed it, at the cache paths it names, and replayed; the expected set is
# the one that lane was accounted against.
captured="$here/account-lane-test"
captured_lane_case() { # name, expected exit, kernel, verdict line, then the ::error:: lines exactly
  local name=$1 want=$2 kernel=$3 verdict=$4 root="$work/captured/$1" got=0 problem='' errors output
  shift 4
  errors=$(if [ $# -gt 0 ]; then printf '%s\n' "$@"; fi)
  mkdir -p "$root/.github" "$root/artifacts" "$root/cache/o"
  cp "$here/account-lane.sh" "$root/.github/"
  printf '#!/usr/bin/env bash\nexec "$@"\n' > "$root/.github/lane.sh"
  chmod +x "$root/.github/lane.sh"
  cp "$captured/all-suites.log" "$root/artifacts/"
  awk -v o="$root/cache/o" '
    /^== / { n = split($2, p, "/"); d = o "/" p[n - 1]; out = d "/" p[n] ".output"
             system("mkdir -p \"" d "\""); printf "" > out; next }
    out != "" { print > out }' "$captured/direct-lane.log"
  for output in "$root"/cache/o/*/*.output; do
    stand_in "${output%.output}"
  done
  (
    cd "$root"
    export LANE_KERNEL=$kernel EXPECTED_SKIPS="$captured/expected-skips.tsv" \
      ZIG_LOCAL_CACHE_DIR="$root/cache" GITHUB_STEP_SUMMARY="$root/step-summary.md" LANE_OPTIMIZE=debug
    bash .github/account-lane.sh artifacts
  ) > "$root/out.txt" 2>&1 || got=1
  [ "$got" = "$want" ] || problem="exit $got, wanted $want"
  problem+=$(exact_errors "$root/out.txt" "$errors")
  grep -Fxq "$verdict" "$root/out.txt" || problem="$problem missing verdict: $verdict"
  grep -Fxq "$verdict" "$root/step-summary.md" || problem="$problem step summary lost the verdict"
  if grep -qv -e '^::error::' -e '^Run directly: ' "$root/out.txt"; then
    problem="$problem printed more than the checker's diagnostics"
  fi
  # The replay reproduces the run's own output, suite by suite, but for the
  # lane adapter's first line and where the cache was.
  if ! cmp -s <(sed 's#^== .*/o/#== #' "$root/artifacts/direct-lane.log") \
      <(sed '1d; s#^== .*/o/#== #' "$captured/direct-lane.log"); then
    problem="$problem the replay differs from the captured run"
  fi
  report "$name" "$problem" "$root/out.txt"
}

base_log | case_ floor-clean 0 6.12.115
base_log | sed 's/static napi (6.13)...SKIP/static napi (6.13)...OK/' | case_ runner-clean 0 7.0.0
base_log | sed '0,/dynamic napi...OK/s//dynamic napi...SKIP/' | case_ unexpected-skip 1 6.12.115
base_log | sed 's/dynamic napi...OK/dynamic napi...SKIP/' | case_ shared-unexpected-skip 1 6.12.115
base_log | case_ allowance-on-wrong-line 1 6.18.60
base_log | sed 's/static napi (6.13)...SKIP/static napi (6.13)...OK/' | case_ stale-allowance 1 6.12.115
base_log | sed '0,/evidence only...SKIP/s//evidence only...OK/' | case_ build-disabled-missing 1 6.12.115
base_log | sed 's/^OK$/the test printed this too/' | case_ unrecognised-result 1 6.12.115
base_log | case_ totals-differ 1 6.12.115
base_log | case_ cached-summary 1 6.12.115
base_log | case_ cached-without-counts 1 6.12.115
base_log | case_ no-recognised-summary 1 7.0.0
base_log | case_ missing-summary 1 6.12.115
base_log | case_ unwritable-counts 1 6.12.115
base_log | case_ malformed-summary 1 6.12.115
base_log | case_ inconsistent-summary 1 6.12.115
base_log | case_ inventory-missing 1 6.12.115
base_log | case_ inventory-extra 1 6.12.115
base_log | case_ executable-filtering 0 6.12.115
base_log | case_ replay-failure 1 6.12.115
base_log | case_ adapter-failure 1 6.12.115
base_log | case_ unwritable-replay-log 1 6.12.115
base_log | case_ replay-failure-unwritable-log 1 6.12.115
base_log | case_ partial-replay-log 1 6.12.115
base_log | case_ replay-failure-partial-log 1 6.12.115
base_log | case_ skipped-differ 1 6.12.115
base_log | sed 's/check prints first\.\.\./check prints first--/' | case_ malformed-result 1 6.12.115
base_log | case_ large-allowance 0 6.12.115
base_log | sed 's/static napi (6.13)/different check/g' | case_ unused-allowance 1 6.12.115
base_log | case_ malformed-expected-set 1 6.12.115
base_log | case_ policy-read-failure 1 6.12.115
base_log | sed 's/\.\.\.SKIP$/...OK/' | case_ empty-policy 0 6.12.115
base_log | sed 's/\.\.\.SKIP$/...OK/' | case_ missing-policy 1 6.12.115
base_log | case_ unterminated-policy 0 6.12.115
base_log | case_ unnamed-summary 0 6.12.115
base_log | case_ diagnostic-preamble 0 6.12.115
base_log | case_ reused-summary 0 6.12.115
base_log | case_ missing-summary-header 1 6.12.115
base_log | case_ diagnostic-only-summary 1 6.12.115
base_log | case_ relative-artifacts 0 6.12.115
base_log | case_ default-cache 0 6.12.115
base_log | case_ 'paths with spaces' 0 6.12.115

required_log | required_case required-clean 0 --
required_log | sed 's/mask scrape\.\.\.OK/mask scrape...SKIP/; s/^All 3 tests passed\.$/2 passed; 1 skipped; 0 failed./' \
  | required_case required-skip 1 '::error::skipped in {log}: metrics.test.mask scrape' \
    "::error::the test runner's count in {log} is '2 passed; 1 skipped; 0 failed.', not 'All 3 tests passed.'" --
# Zig 0.17's shapes for a failed test, a test that crashed the runner, and
# a build that ran nothing.
required_log | sed 's/^3\/3 metrics.test.mask scrape\.\.\.OK$/3\/3 metrics.test.mask scrape...FAIL (TestUnexpectedResult)\n\/zig\/lib\/std\/testing.zig:584:14: 0x10a0f1f in expect (test)\n    if (!ok) return error.TestUnexpectedResult;/; s/^All 3 tests passed\.$/2 passed; 0 skipped; 1 failed.\nerror: the following test command failed with exit code 1:/' \
  | required_case required-fail 1 '::error::failed in {log}: metrics.test.mask scrape' \
    "::error::the test runner's count in {log} is '2 passed; 0 skipped; 1 failed.', not 'All 3 tests passed.'" --
required_log | sed '/^OK$/,$d; s/^\(2\/3 .*\)$/\1\nthread 4242 panic: reached unreachable code/' \
  | required_case required-crash 1 '::error::no recognised result in {log}: worker.test.prints first' \
    "::error::the test runner's count in {log} is missing, not 'All 2 tests passed.'" --
printf '%s\n' '# lane kernel: 6.12.115-0612115-generic (virtme-ng guest, 2 CPUs)' \
  'src/worker.zig:1:1: error: expected type expression' \
  'error: the following command failed with 1 compilation errors:' \
  | required_case required-absent 1 '::error::no test ran in {log}' --
# The runner's own count checks the table: a test line the parser misses
# leaves them apart.
required_log | sed 's/^1\/3 worker.test.ring setup\.\.\./1\/3 worker.test.ring setup --/' \
  | required_case required-runner-count-disagrees 1 \
    "::error::the test runner's count in {log} is 'All 3 tests passed.', not 'All 2 tests passed.'" --
required_log | sed '$d' \
  | required_case required-runner-count-missing 1 \
    "::error::the test runner's count in {log} is missing, not 'All 3 tests passed.'" --
# --exactly: the tests that ran are these, by full name. A renamed, lost,
# swapped or added test fails, not only a wrong count.
exactly=(--exactly 'worker.test.ring setup' 'worker.test.prints first' 'metrics.test.mask scrape')
required_log | required_case required-exactly 0 -- "${exactly[@]}"
required_log | sed 's/mask scrape\.\.\./mask scrape, renamed.../' \
  | required_case required-exactly-renamed 1 '::error::did not run in {log}: metrics.test.mask scrape' \
    '::error::ran in {log}, but is not named: metrics.test.mask scrape, renamed' -- "${exactly[@]}"
required_log | sed '/mask scrape/d; s/^All 3 tests/All 2 tests/' \
  | required_case required-exactly-lost 1 '::error::did not run in {log}: metrics.test.mask scrape' -- "${exactly[@]}"
required_log | sed 's/^All 3 tests passed\.$/4\/4 worker.test.added...OK\nAll 4 tests passed./' \
  | required_case required-exactly-added 1 '::error::ran in {log}, but is not named: worker.test.added' -- "${exactly[@]}"
# --count: exactly n of the tests that ran have names that start with the
# prefix, as the attempt store's contract pins its fixtures. One prints
# before its result, which a count of "...OK" lines would miss.
required_log | required_case required-prefix-count 0 -- --count worker.test. 2
required_log | required_case required-exactly-and-count 0 -- "${exactly[@]}" --count worker.test. 2
required_log | required_case required-prefix-count-short 1 \
  '::error::{log} ran 2 tests named worker.test.*, not 3' -- --count worker.test. 3
required_log | required_case required-prefix-count-over 1 \
  '::error::{log} ran 2 tests named worker.test.*, not 1' -- --count worker.test. 1
# A step's misspelt expectation fails the step; it is never ignored.
required_log | required_case required-unknown-argument 1 \
  '::error::account-lane.sh required: unknown argument --exact' -- --exact 'worker.test.ring setup'

# The captured lane passes on its own kernel line with the verdict the run
# printed, and fails as a 6.18 lane on its six static NAPI skips alone.
captured_lane_case captured-lane 0 6.12.115 \
  'Run directly: 819 tests, 94 skips; 88 build-disabled, 6 allowed for this kernel line.'
unallowed=()
for suite in 4-evidence-0 4-evidence-256 4-slot-mask 8-evidence-0 8-evidence-256 8-slot-mask; do
  unallowed+=("::error::skips on 6.18.60 but is neither build-disabled nor allowed for this kernel line: sys.test.NAPI static tracking (6.13): mode switch, add/del semantics, read-back (test-zc-slots-$suite)")
done
captured_lane_case captured-lane-as-6.18 1 6.18.60 \
  'Run directly: 819 tests, 94 skips; 88 build-disabled, 0 allowed for this kernel line.' "${unallowed[@]}"
# The lane's Required logs pass with the expectations test.yml gave their
# steps when the lane ran: the four mask fixtures by full name, and 21 store
# fixtures. test.yml's own arguments are not read here: the capture is
# frozen, and would fail every later change to what a step expects. The
# lanes check those.
required_case captured-worker 0 -- < "$captured/worker-4.log"
required_case captured-slot-mask 0 -- --exactly \
  'metrics.test.the slot-use mask costs a normal build nothing and a mask build no cache line' \
  'metrics.test.slot-use mask scrapes the bitwise OR of every worker, never a sum' \
  'worker.test.slot-use mask records each zero-copy slot whose data completion owes a notification' \
  'worker.test.slot-use mask ignores copying sends, errors, empty and notification-free completions, and notifications' \
  < "$captured/slot-mask-4.log"
required_case captured-benchmark 0 -- < "$captured/benchmark.log"
required_case captured-attempt-store 0 -- --count validation_store.test. 21 < "$captured/attempt-store.log"
required_case captured-attempt-store-short 1 '::error::{log} ran 21 tests named validation_store.test.*, not 22' \
  -- --count validation_store.test. 22 < "$captured/attempt-store.log"
if [ "${ACCOUNT_LANE_TEST_CANARY-}" = 1 ]; then
  base_log | case_ canary 1 6.12.115
fi
if [ -s "$failed" ]; then
  echo "::error::account-lane.sh self-test: $(wc -l < "$failed") case(s) failed: $(paste -sd ' ' "$failed")"
  exit 1
fi
