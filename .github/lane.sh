#!/usr/bin/env bash
# Runs one command on this test.yml lane's kernel (ADR-0027: supported means
# tested). LANE_KERNEL=runner runs it here, on the runner's own kernel. Any
# other value is a pinned kernel.org version, booted under KVM with
# virtme-ng from Ubuntu's mainline build of it.
#
# The guest is a copy-on-write snapshot of this runner: the checkout, the
# toolchain and everything else are as they are here, and what the guest
# writes is discarded, except in the Zig cache, which it shares read-write.
# Zig's native target is the running kernel's version and CPU, so a lane
# compiles its own binaries; the shared cache keeps them for its later
# steps and for the runner's kernel to rerun. The command runs as the
# runner's user, never root, so memlock accounting matches the runner lane.
# Its output streams back with stderr folded into stdout, in order, and its
# exit status is this script's; a guest that dies first exits 255.
#
#   LANE_KERNEL=6.12.115 .github/lane.sh zig build test --summary all
set -euo pipefail

kernel=${LANE_KERNEL:?LANE_KERNEL must be runner or a kernel version}
if [ "$kernel" = runner ]; then
  echo "# lane kernel: $(uname -r) (runner)"
  exec "$@"
fi

shared=()
for dir in "${ZIG_LOCAL_CACHE_DIR-}" "${ZIG_GLOBAL_CACHE_DIR-}"; do
  if [ -n "$dir" ] && [[ " ${shared[*]-} " != *" --rwdir=$dir "* ]]; then
    mkdir -p "$dir"
    shared+=("--rwdir=$dir")
  fi
done

script=$(mktemp "${RUNNER_TEMP:?}/lane.XXXXXX")
trap 'rm -f "$script"' EXIT
{
  echo 'exec 2>&1'
  # The guest starts from a clean login environment; carry over what the
  # command needs to find the toolchain and the shared Zig cache.
  for name in PATH ZIG_GLOBAL_CACHE_DIR ZIG_LOCAL_CACHE_DIR RUNNER_TEMP LANE_KERNEL; do
    printf 'export %s=%q\n' "$name" "${!name-}"
  done
  printf 'cd %q\n' "$PWD"
  printf 'case $(uname -r) in %q-*) ;; *) echo "lane: booted $(uname -r), not %q"; exit 97 ;; esac\n' "$kernel" "$kernel"
  echo '[ "$(id -u)" != 0 ] || { echo "lane: guest command runs as root"; exit 98; }'
  echo 'echo "# lane kernel: $(uname -r) (virtme-ng guest, $(nproc) CPUs)"'
  printf 'exec'
  printf ' %q' "$@"
  printf '\n'
} > "$script"

# Not exec: the trap removes the script once the guest is gone.
vng --run "v$kernel" --user "$(id -un)" --cpus "$(nproc)" \
  --memory "${LANE_MEMORY:-4G}" "${shared[@]}" -- bash "$script"
