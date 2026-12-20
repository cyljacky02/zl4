#!/usr/bin/env bash
# Process / Wire acceptance for #189 (control_retirement.py), in a fresh,
# loopback-only network namespace, as the calling user:
#
#   control_retirement.sh ZL4 [--cases idle,window,...] [--rounds N] > OUT.jsonl
#
# Only for a trusted, disposable Linux guest with passwordless sudo. Root is
# used for the namespace and its loopback alone; the driver and zl4 run with
# the caller's UID/GID, no supplementary groups and no new privileges. Nothing
# outside the new namespace changes. WATCHDOG bounds the whole run (seconds).
set -euo pipefail
exec sudo -n timeout --kill-after=5 "${WATCHDOG:-600}" unshare -n bash -ec '
  [[ $(readlink /proc/self/ns/net) != $(readlink /proc/1/ns/net) ]]
  ip link set lo up
  exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
    python3 -IuB "$0" "$@"
' "$(dirname "$(realpath "$0")")/control_retirement.py" "$(realpath "$1")" "${@:2}"
