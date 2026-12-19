#!/usr/bin/env bash
# Usage: bash handoff-run.sh [joint]; from a guest directory with binaries and handoff.py
set -eu -o pipefail
run() {
    sudo -n timeout 20s unshare -n bash -ec '
      ip link set lo up
      exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs python3 -IuB handoff.py "$@"
    ' _ "./$1/zig-out/bin/zl4" "${@:2}"
}
run 91636a3
run 77d1c36
if [[ ${1:-} == joint ]]; then
    run joint --paired-burst
fi
