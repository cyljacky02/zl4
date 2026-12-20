#!/usr/bin/env bash
# Process / Wire acceptance for #172 (udp_move_transactional.py).
#
#   udp_move_transactional.sh ZL4 OUT.jsonl [full-first|nonfull-first ...]
#
# Trusted, disposable Linux guest; non-root user with passwordless sudo. Each
# case gets a fresh network namespace under a watchdog. Nothing outside the
# namespace is changed. The driver and the proxy run without root or
# supplementary groups. Appends one JSON row per case to OUT.jsonl; exits
# nonzero if any case failed or could not run.
set -euo pipefail
zl4=$(realpath "$1")
out=$2
shift 2
orders=(full-first nonfull-first)
[[ $# -eq 0 ]] || orders=("$@")
here=$(dirname "$(realpath "$0")")
status=0
for order in "${orders[@]}"; do
  rc=0
  sudo -n timeout --kill-after=10s 90s unshare --net --fork bash -ec '
    ns=$(readlink /proc/self/ns/net)
    [[ $ns != $(readlink /proc/1/ns/net) ]]
    ip link set lo up
    export ISOLATED_NET=$ns
    exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
      python3 -IuB "$3/udp_move_transactional.py" "$1" --order "$2"
  ' _ "$zl4" "$order" "$here" >>"$out" || rc=$?
  echo "case order=$order exit=$rc" >&2
  [[ $rc -eq 0 ]] || status=1
done
exit $status
