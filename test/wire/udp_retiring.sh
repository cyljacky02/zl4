#!/usr/bin/env bash
# Process / Wire: retiring UDP binding generations (udp_retiring.py; #187).
#
#   udp_retiring.sh ZL4 OUT.jsonl [CASE ...]
#
# CASE is TOPOLOGY:MODE[:k=v...], e.g. repeat:capped:spare=2:variant=fresh:rate=256,
# simul:control:order=1-first, pinned:control:hold=0 (defaults: spare=2,
# variant=standard, rate=256, order=0-first, hold=1; pinned is not shaped).
# FAULT=name plants pinned's fault. Without one, the product's rows
# (udp_retiring.py --list); the others need #172's labelled movement adapter
# (--list-adapter).
#
# Trusted, disposable Linux guest; non-root user with passwordless sudo. Each
# case gets a fresh network namespace (only lo) under a watchdog. Inside it,
# as root and before dropping privileges: the namespace's own automatic port
# range (40000-40127) and, for rate>0, a prio qdisc on the namespace's lo that
# sends only datagrams to 127.0.0.9 (the slow client) through a TBF of that
# rate. Nothing outside the namespace is changed. The driver and the proxy run
# without root, supplementary groups or new privileges. Appends one judged row
# per case (wire_verdict.py) to OUT.jsonl and the driver's raw stdout to
# OUT.jsonl.raw; exits nonzero unless every row is a pass. Takes no lock: a
# caller that needs one (timing lab) wraps this script.
set -euo pipefail
zl4=$(realpath "$1")
out=$2
shift 2
here=$(dirname "$(realpath "$0")")
. "$here/wire_verdict.sh"
# A passing row of this driver (wire_verdict.py): its outcome field if not
# `verdict`, and every other field a row and a check may carry.
wire_shape=(--outcome status --fields 'issue topology mode spare variant rate order hold qdisc_before qdisc_after identity config
    initial events slots refused fresh drained late final total placement mid counterexample_fresh_refused
    tries exit absent:empty receipts replies icmp log_events errors:empty errors_by_category:empty' --details checks)
cases=("$@")
if [ ${#cases[@]} -eq 0 ]; then
  wire_cases "$here/udp_retiring.py" 2 || exit 2
fi
init_range=$(tr -s '\t ' ' ' </proc/sys/net/ipv4/ip_local_port_range)
status=0 raw=$out.now
for spec in "${cases[@]}"; do
  IFS=: read -r topology mode rest <<<"$spec"
  args=(--topology "$topology" --mode "$mode" --case "$spec")
  rate=256
  [ "$topology" != pinned ] || rate=0
  if [[ -n ${rest:-} ]]; then
    IFS=: read -ra kv <<<"$rest"
    for item in "${kv[@]}"; do
      key=${item%%=*} val=${item#*=}
      case $key in
        spare|variant|order|hold) args+=("--$key" "$val") ;;
        rate) rate=$val ;;
        *) echo "unknown case field $item" >&2; exit 2 ;;
      esac
    done
  fi
  args+=(--rate "$rate" ${FAULT:+--fault "$FAULT"})
  rc=0
  sudo -n timeout --kill-after=10s 150s unshare --net --fork bash -ec '
    ns=$(readlink /proc/self/ns/net)
    [[ $ns != $(readlink /proc/1/ns/net) ]]
    ip link set lo up
    sysctl -q -w net.ipv4.ip_local_port_range="40000 40127"
    if [[ $4 != 0 ]]; then
      bash "$2/lo_steer.sh"
      tc qdisc add dev lo root handle 1: prio bands 3 priomap 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1
      tc qdisc add dev lo parent 1:3 handle 30: tbf rate "$4"kbit burst 1540 latency 45s
      tc filter add dev lo parent 1: protocol ip prio 1 u32 match ip dst 127.0.0.9/32 flowid 1:3
    fi
    export ISOLATED_NET=$ns INIT_PORT_RANGE=$3
    exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
      python3 -IuB "$2/udp_retiring.py" "$1" "${@:5}"
  ' _ "$zl4" "$here" "$init_range" "$rate" "${args[@]}" >"$raw" || rc=$?
  echo "case $spec exit=$rc" >&2
  wire_judge "$out" "$out.raw" "$spec" "" "$rc" "$raw" || status=1
done
[[ $(tr -s '\t ' ' ' </proc/sys/net/ipv4/ip_local_port_range) == "$init_range" ]] || { echo "guest port range changed" >&2; exit 3; }
exit $status
