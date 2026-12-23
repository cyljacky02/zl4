#!/usr/bin/env bash
# Process / Wire acceptance for #172 (udp_move_transactional.py).
#
#   udp_move_transactional.sh ZL4 OUT.jsonl [--wildcard [--pinned]] [full-first|nonfull-first|connect-failure ...]
#
# Trusted, disposable Linux guest; non-root user with passwordless sudo. Each
# case gets a fresh network namespace under a watchdog. The only sysctl
# written is the namespace's own automatic port range (40000-40127, so the
# source phase can hold every free port); nothing outside the namespace is
# changed. The driver and the proxy run without root or supplementary groups;
# the driver lowers only its own child's descriptor limit. Appends one judged
# row per case (wire_verdict.py: exactly one JSON row for that order, explicit
# checks all ok, driver status 0) to OUT.jsonl and the driver's raw stdout to
# OUT.jsonl.raw; exits nonzero unless every row is a pass. Takes no lock: a
# caller that needs one (timing lab) wraps this script.
set -euo pipefail
zl4=$(realpath "$1")
out=$2
shift 2
flags=() asked=()  # the policy the row must say it ran
if [[ ${1:-} == --wildcard ]]; then
  flags+=(--wildcard) asked+=(wildcard:=true); shift
  if [[ ${1:-} == --pinned ]]; then flags+=(--pinned) asked+=(pinned:=true); shift; fi
fi
orders=(full-first nonfull-first)
[[ $# -eq 0 ]] || orders=("$@")
here=$(dirname "$(realpath "$0")")
. "$here/wire_verdict.sh"
# A passing row of this driver (wire_verdict.py): its outcome field if not
# `verdict`, and every other field a row and a check may carry.
wire_shape=(--outcome status --fields 'absent claims config connect_errno errors:empty errors_by_category:empty events exit final
    final_sockets full_worker global_spare health_down identity initial initial_sockets issue
    log_events occupancy phases pinned probes rings total wildcard')
init_range=$(tr -s '\t ' ' ' </proc/sys/net/ipv4/ip_local_port_range)
status=0 raw=$out.now
for order in "${orders[@]}"; do
  rc=0
  sudo -n timeout --kill-after=10s 120s unshare --net --fork bash -ec '
    ns=$(readlink /proc/self/ns/net)
    [[ $ns != $(readlink /proc/1/ns/net) ]]
    ip link set lo up
    sysctl -q -w net.ipv4.ip_local_port_range="40000 40127"
    export ISOLATED_NET=$ns INIT_PORT_RANGE=$4
    exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
      python3 -IuB "$3/udp_move_transactional.py" "$1" --order "$2" "${@:5}"
  ' _ "$zl4" "$order" "$here" "$init_range" "${flags[@]}" > "$raw" || rc=$?
  echo "case order=$order exit=$rc" >&2
  wire_judge "$out" "$out.raw" "$order" "" "$rc" "$raw" order="$order" "${asked[@]}" || status=1
done
[[ $(tr -s '\t ' ' ' </proc/sys/net/ipv4/ip_local_port_range) == "$init_range" ]] || { echo "guest port range changed" >&2; exit 3; }
exit $status
