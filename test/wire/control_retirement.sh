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
#
# The driver's lines go to stdout unchanged. The shared judgement
# (wire_verdict.py stream) then goes to stderr and decides the exit status:
# 0 only if the driver exited 0 and printed one identity line, passing
# scanner controls, exactly one row per requested case and round, each with
# explicit checks all ok, and a summary that reconciles with them.
set -euo pipefail
here=$(dirname "$(realpath "$0")")
driver="$here/control_retirement.py"
cases=$(python3 -IB "$driver" --list)
rounds=5  # control_retirement.py's default
args=("${@:2}")
for ((i = 0; i < ${#args[@]}; i++)); do
  case ${args[i]} in
    --cases) cases=${args[i + 1]} ;;
    --cases=*) cases=${args[i]#--cases=} ;;
    --rounds) rounds=${args[i + 1]} ;;
    --rounds=*) rounds=${args[i]#--rounds=} ;;
  esac
done
rc=0
raw=$(sudo -n timeout --kill-after=5 "${WATCHDOG:-600}" unshare -n bash -ec '
  [[ $(readlink /proc/self/ns/net) != $(readlink /proc/1/ns/net) ]]
  ip link set lo up
  exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
    python3 -IuB "$0" "$@"
' "$driver" "$(realpath "$1")" "${@:2}") || rc=$?
[ -z "$raw" ] || printf '%s\n' "$raw"
printf '%s' "$raw" | python3 -IB "$here/wire_verdict.py" stream "" "$rc" "$cases" "$rounds" >&2
