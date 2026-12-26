#!/usr/bin/env bash
# Runs one command on this test.yml lane's kernel (ADR-0027: supported means
# tested). LANE_KERNEL=runner runs it here, on the runner's own kernel. Any
# other value is a pinned kernel.org version, booted under KVM with
# virtme-ng from Ubuntu's mainline build of it.
#
# The guest is a copy-on-write snapshot of this runner: the checkout, the
# toolchain and everything else are as they are here, and what the guest
# writes is discarded, except in the shared Zig cache or, for --wire and
# --process-wire only, a fresh attempt directory. Only those two's setup of
# the guest runs as root.
# Zig's native target is the running kernel's version and CPU, so a lane
# compiles its own binaries; the shared cache keeps them for its later
# steps and for the runner's kernel to rerun. Tests and the proxy run as the
# runner's user, so memlock accounting matches the runner lane.
# Its output streams back with stderr folded into stdout, in order, and its
# exit status is this script's; a guest that dies first exits 255.
#
#   LANE_KERNEL=6.12.115 .github/lane.sh zig build test --summary all
#
# --wire <revision> is the release's Process / Wire evidence (wire-lane.sh).
# --process-wire <binary> <sha256> <revision> is test.yml's opt-in lane of the
# whole suites (process-wire-guest.sh): correctness evidence, no release's.
set -euo pipefail

kernel=${LANE_KERNEL:?LANE_KERNEL must be runner or a kernel version}
if [ "$kernel" = runner ]; then
  [[ ${1-} != --wire && ${1-} != --process-wire ]] || { echo '::error::wire setup requires a disposable guest'; exit 1; }
  echo "# lane kernel: $(uname -r) (runner)"
  exec "$@"
fi

guest_user=$(id -un)
[[ $(id -u) != 0 ]] || { echo '::error::start guests as an unprivileged user'; exit 1; }
shared=()
if [[ ${1-} == --wire ]]; then
  # virtme-ng may not have guest sudo. Only this fixed namespace setup
  # starts as guest root. Do not share writable Zig caches with it.
  [[ $# == 2 && $2 =~ ^[0-9a-f]{40}$ ]]
  mkdir "${RUNNER_TEMP:?}/wire"
  mkdir "$RUNNER_TEMP/wire/$kernel"
  shared=("--rwdir=$RUNNER_TEMP/wire")
  guest_user=root
  set -- bash .github/wire-lane.sh .github/release-evidence.tsv "$RUNNER_TEMP/candidate/zl4" \
    "$2" "$kernel" "$RUNNER_TEMP/wire" "$(id -u)" "$(id -g)"
elif [[ ${1-} == --process-wire ]]; then
  [[ $# == 4 && $3 =~ ^[0-9a-f]{64}$ && $4 =~ ^[0-9a-f]{40}$ ]] \
    || { echo '::error::usage: lane.sh --process-wire <binary> <sha256> <revision>'; exit 1; }
  mkdir "${RUNNER_TEMP:?}/process-wire"
  mkdir "$RUNNER_TEMP/process-wire/$kernel"
  shared=("--rwdir=$RUNNER_TEMP/process-wire")
  guest_user=root
  # A runner's shared CPUs can leave a veth's receive queue unread for longer
  # than the default 1,000 packets last. That loss is the path's, not zl4's,
  # and a row that sees it has no verdict.
  set -- bash -c 'sysctl -q -w net.core.netdev_max_backlog=10000 && exec bash .github/process-wire-guest.sh "$@"' \
    process-wire-guest "$2" "$3" "$4" "$kernel" "$(uname -m)" \
    "$RUNNER_TEMP/process-wire" "$(id -u)" "$(id -g)"
else
  for dir in "${ZIG_LOCAL_CACHE_DIR-}" "${ZIG_GLOBAL_CACHE_DIR-}"; do
    if [ -n "$dir" ] && [[ " ${shared[*]-} " != *" --rwdir=$dir "* ]]; then
      mkdir -p "$dir"
      shared+=("--rwdir=$dir")
    fi
  done
fi

script=$(mktemp "${RUNNER_TEMP:?}/lane.XXXXXX")
trap 'rm -f "$script"' EXIT
{
  echo 'set -e; exec 2>&1'
  # The guest starts from a clean login environment; carry over what the
  # command needs to find the toolchain and the shared Zig cache.
  for name in PATH ZIG_GLOBAL_CACHE_DIR ZIG_LOCAL_CACHE_DIR RUNNER_TEMP LANE_KERNEL; do
    printf 'export %s=%q\n' "$name" "${!name-}"
  done
  printf 'cd %q\n' "$PWD"
  printf 'case $(uname -r) in %q-*) ;; *) echo "lane: booted $(uname -r), not %q"; exit 97 ;; esac\n' "$kernel" "$kernel"
  if [[ $guest_user != root ]]; then
    echo '[ "$(id -u)" != 0 ] || { echo "lane: guest command runs as root"; exit 98; }'
  fi
  echo 'echo "# lane kernel: $(uname -r) (virtme-ng guest, $(nproc) CPUs)"'
  printf 'exec'
  printf ' %q' "$@"
  printf '\n'
} > "$script"

# Not exec: the trap removes the script once the guest is gone.
vng --run "v$kernel" --user "$guest_user" --cpus "$(nproc)" \
  --memory "${LANE_MEMORY:-4G}" "${shared[@]}" -- bash "$script"
