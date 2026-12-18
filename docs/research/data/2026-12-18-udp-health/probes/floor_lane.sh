#!/bin/bash
# Runs in the VM, from the worktree (read-only mount): the repository's own lane accounting
# (.github/account-lane.sh), Debug then ReleaseFast, on a copy of the tree whose lane adapter is a local exec
# because the VM already runs the lane's kernel.
#
# The build and the accounting must share one fresh cache. account-lane.sh reruns the test binaries it finds in
# $ZIG_LOCAL_CACHE_DIR; pointed at a cache that earlier builds had used, it accounted for their binaries instead,
# and passed when the counts happened to agree. The first receipts made for this change had that fault and are
# not kept.
set -u
rm -rf ~/w/fix156; mkdir -p ~/w/fix156
tar -C . --exclude=.git --exclude=council --exclude=.discovery --exclude=.zig-cache --exclude=zig-out -cf - . | tar -C ~/w/fix156 -xf -
cd ~/w/fix156 && printf '#!/usr/bin/env bash\nexec "$@"\n' > .github/lane.sh && chmod +x .github/lane.sh
echo "# kernel=$(uname -r) arch=$(uname -m) LANE_KERNEL=${LANE:-6.12.115} zig=$(zig version) expected-skips rows=$(grep -vc '^#' .github/expected-skips.tsv)"
for mode in false true; do
  opt=$([ $mode = false ] && echo debug || echo fast)
  rm -rf .zig-cache /tmp/lane-$opt; mkdir -p /tmp/lane-$opt
  export ZIG_LOCAL_CACHE_DIR=$PWD/.zig-cache
  zig build test -Drelease=$mode --summary all > /tmp/lane-$opt/all-suites.log 2>&1; b=$?
  echo "## $opt: zig build test exit=$b  $(grep -a "^Build Summary" /tmp/lane-$opt/all-suites.log)"
  GITHUB_STEP_SUMMARY=/tmp/lane-$opt/summary.md LANE_KERNEL=${LANE:-6.12.115} LANE_OPTIMIZE=$opt bash .github/account-lane.sh /tmp/lane-$opt 2>&1 | grep -a "::error::\|^Run directly" | cut -c1-220
  echo "## $opt: account-lane.sh exit=${PIPESTATUS[0]}"
  # The nine tests this change adds, in each of the six suites built from src/main.zig: 54 rows, all OK.
  awk -F'\t' '$2 ~ /^(health\.test\.|config\.test\.health|upstream\.test\.serves|udp\.test\.a session whose backend is DOWN|udp\.test\.a refusal on a send|udp\.test\.the errors that mean)/ { n++; if ($3 == "OK") ok++ } END { printf "## '$opt': this change'"'"'s tests in results.tsv: %d OK of %d rows\n", ok, n }' /tmp/lane-$opt/results.tsv
done
