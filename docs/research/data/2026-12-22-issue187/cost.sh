#!/usr/bin/env bash
# cost.sh ROUNDS NAME=BINARY[,udp_reuse_after][,idle_timeout] ... : cost.py in
# a fresh network namespace, as the ordinary user, under the timing lock.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
uname -r
exec flock -x -w 7200 /tmp/zl4-167-timing.lock sudo -n timeout -k 10 900 unshare --net --fork bash -ec '
  ip link set lo up
  exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs python3 -IuB "$0" "$@"
' "$here/cost.py" "$@"
