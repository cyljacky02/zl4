#!/usr/bin/env bash
# One Process / Wire row of udp_retention.py (#184) in a fresh network
# namespace with a watchdog. Trusted disposable Linux guest only; needs
# passwordless sudo for `unshare -n`, plus ip, tc, ss, setpriv and flock.
#
#   bash test/wire/udp_retention.sh OUT.jsonl BINARY ARM SCENARIO [--label L]
#
# Takes the guest's timing lock exclusively; ZL4_TIMING_LOCK=none when the
# caller already holds it, so locks never nest. Appends one judged row
# (wire_verdict.py: exactly one JSON row for ARM, SCENARIO and the --label
# given, default empty, a non-empty `checks` map all true, driver status 0,
# else an error or fail row) to OUT.jsonl and the driver's raw stdout to
# OUT.jsonl.raw. A row the driver did not print (watchdog, crash) is judged an
# error, never a pass. Exit 0 only for a pass; otherwise the driver's status
# if it is 1 (requirement violated) or 2 (invalid), else 1.
set -euo pipefail
out=$1; shift
here=$(cd "$(dirname "$0")" && pwd)
. "$here/wire_verdict.sh"
# A passing row of this driver (wire_verdict.py): its outcome field if not
# `verdict`, and every other field a row and a check may carry.
wire_shape=(--fields 'role accounting binary boot_id busy busy_last_second check_log check_rc config cpu driver_sha256
    drained exit integrity invalid_reasons:empty kernel launch_cell_lines log_tail memory protected
    qdisc recovery retention rmem_default sha256 tcp_closed_before_stop timing version
    violations:empty wmem_default wmem_max')
arm=${2:-} scenario=${3:-} label= prev=
for a in "$@"; do
  [ "$prev" != --label ] || label=$a
  case $a in --label=*) label=${a#--label=} ;; esac
  prev=$a
done
lock=${ZL4_TIMING_LOCK:-/tmp/zl4-167-timing.lock}
locked=(flock -x -w 1200 "$lock")
[ "$lock" != none ] || locked=()
rc=0 raw=$out.now
"${locked[@]}" sudo -n timeout 90s unshare -n python3 -IuB "$here/udp_retention.py" "$@" > "$raw" < /dev/null || rc=$?
printf 'rc=%s %s\n' "$rc" "$*" >&2
st=0
wire_judge "$out" "$out.raw" "${label:-$arm-$scenario}" "$label" "$rc" "$raw" \
  arm="$arm" scenario="$scenario" label="$label" || st=$?
[ "$st" -ne 0 ] || exit 0
case $rc in 1|2) exit "$rc" ;; *) exit 1 ;; esac
