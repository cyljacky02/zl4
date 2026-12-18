#!/bin/bash
# lane_receipt.sh <vm> <LANE_KERNEL> : the repository's own lane accounting (.github/account-lane.sh)
# on that VM's kernel, Debug then ReleaseFast. Only the lane adapter is replaced, by a local exec,
# because the VM already runs the lane's kernel.
vm=$1; lane=$2
limactl shell "$vm" -- bash -lc '
cd ~/w/fix && export PATH=$HOME/w/zig-aarch64-linux-0.17.0:$PATH
printf "#!/usr/bin/env bash\nexec \"\$@\"\n" > .github/lane.sh; chmod +x .github/lane.sh
echo "# kernel=$(uname -r) arch=$(uname -m) LANE_KERNEL='"$lane"' zig=$(zig version) expected-skips rows=$(grep -vc "^#" .github/expected-skips.tsv)"
for mode in false true; do
  opt=$([ $mode = false ] && echo debug || echo fast)
  rm -rf .zig-cache /tmp/lane-$opt; mkdir -p /tmp/lane-$opt
  zig build test -Drelease=$mode --summary all > /tmp/lane-$opt/all-suites.log 2>&1; b=$?
  echo "## $opt: zig build test exit=$b  $(grep -a "^Build Summary" /tmp/lane-$opt/all-suites.log)"
  LANE_KERNEL='"$lane"' LANE_OPTIMIZE=$opt bash .github/account-lane.sh /tmp/lane-$opt 2>&1 | grep -a "::error::\|^Run directly" | cut -c1-220
  echo "## $opt: account-lane.sh exit=${PIPESTATUS[0]}"
done' 2>&1 | grep -v '^time='
