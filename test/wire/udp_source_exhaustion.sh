#!/usr/bin/env bash
# Process / Wire acceptance for #168 (udp_source_exhaustion.py).
#
#   udp_source_exhaustion.sh ZL4 OUT.jsonl [small|actual ...]
#
# Run in a trusted, disposable Linux guest as a non-root user with
# passwordless sudo. Each case gets a fresh network namespace under a
# watchdog; the only sysctl written is the namespace's own port range
# (`small`). The driver and the proxy run without root or supplementary
# groups. `actual` keeps the namespace's default range, checked equal to the
# guest's. Appends one judged row per case (wire_verdict.py: exactly one JSON
# row for that order, explicit checks all ok, driver status 0) to OUT.jsonl
# and the driver's raw stdout to OUT.jsonl.raw; exits nonzero unless every
# row is a pass.
set -euo pipefail
zl4=$(realpath "$1")
out=$2
shift 2
widths=(small actual)
[[ $# -eq 0 ]] || widths=("$@")
here=$(dirname "$(realpath "$0")")
. "$here/wire_verdict.sh"
# A passing row of this driver (wire_verdict.py): its outcome field if not
# `verdict`, and every other field a row and a check may carry.
wire_shape=(--outcome ok --fields 'backend_counts before_stop binary boot_id config_sha256 exhaustion_probe_errno existing exit
    final_log full health_accepts held_after_stop:empty init_port_range kernel log_errors log_head
    machine netns pid port_range python release repeated warm'
  --details 'accepts delta down exit final freed_port held:empty kept new outcome seen stolen:empty tcp_relay')
init_range=$(tr -s '\t ' ' ' </proc/sys/net/ipv4/ip_local_port_range)
status=0 raw=$out.now
for width in "${widths[@]}"; do
  for order in retry-first fresh-first; do
    limit=90s ports=32  # the width the row must say it ran at
    [[ $width == actual ]] && limit=600s ports=$((${init_range#* } - ${init_range% *} + 1))
    rc=0
    sudo -n timeout --kill-after=10s "$limit" unshare --net --fork bash -ec '
      ns=$(readlink /proc/self/ns/net)
      [[ $ns != $(readlink /proc/1/ns/net) ]]
      ip link set lo up
      case $1 in
        small) sysctl -q -w net.ipv4.ip_local_port_range="40000 40031" ;;
        actual) [[ $(tr -s "\t " " " </proc/sys/net/ipv4/ip_local_port_range) == "$5" ]] ;;
        *) exit 2 ;;
      esac
      export ISOLATED_NET=$ns INIT_PORT_RANGE=$5
      exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
        python3 -IuB "$4/udp_source_exhaustion.py" "$2" --order "$3"
    ' _ "$width" "$zl4" "$order" "$here" "$init_range" > "$raw" || rc=$?
    echo "case width=$width order=$order exit=$rc" >&2
    wire_judge "$out" "$out.raw" "$width-$order" "" "$rc" "$raw" order="$order" width:="$ports" || status=1
  done
done
exit $status
