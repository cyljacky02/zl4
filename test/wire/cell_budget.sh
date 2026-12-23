#!/usr/bin/env bash
# One Process / Wire row of cell_budget.py (#182) in a fresh network
# namespace with a watchdog. Trusted disposable Linux guest only; needs
# passwordless sudo for `unshare -n`, plus ip, tc, setpriv and flock.
#
#   bash test/wire/cell_budget.sh OUT.jsonl BINARY SCENARIO [cell_budget.py options...]
#
# Takes the guest's timing lock exclusively; ZL4_TIMING_LOCK=none when the
# caller already holds it, so locks never nest; ZL4_LOCK_WAIT bounds the wait
# for it (seconds, default 1200). Appends one judged row
# (wire_verdict.py: exactly one JSON row for SCENARIO and the --label given,
# default empty, a non-empty `checks` map all true, driver status 0, else an
# error or fail row) to OUT.jsonl and the driver's raw stdout to
# OUT.jsonl.raw. A row the driver did not print (watchdog, crash) is judged an
# error, never a pass. Exit 0 only for a pass; otherwise the driver's status
# if it is 1 (requirement violated) or 2 (invalid), else 1.
set -euo pipefail
out=$1; shift
here=$(cd "$(dirname "$0")" && pwd)
. "$here/wire_verdict.sh"
# A passing row of this driver (wire_verdict.py): its outcome field if not
# `verdict`, and every other field a row and a check may carry.
wire_shape=(--fields 'role binary boot_id budget bulk_cell busy check_log check_rc config driver_sha256 exit
    expect_held expect_pending final final_cell_lines flows kernel launch_cell_lines offer sha256
    stream version violations:empty window_s workers after_completion after_expiry first first_wave
    held mixed new_while_retiring original pressure probes protected quiescent relief retained
    retiring second_wave window connects idle listener_pending phases plant
    geometry load module_sha256 probe_slip_ms shed busy_service ledger plateau cell stuck samples cost
    proxy_said quiescent_ms retired_with_replies_pending tries ended attempts')
scenario=${2:-} label= prev=
for a in "$@"; do
  [ "$prev" != --label ] || label=$a
  case $a in --label=*) label=${a#--label=} ;; esac
  prev=$a
done
lock=${ZL4_TIMING_LOCK:-/tmp/zl4-167-timing.lock}
locked=(flock -x -w "${ZL4_LOCK_WAIT:-1200}" "$lock")
[ "$lock" != none ] || locked=()
raw=$out.now
# Status 4: its setup was not reached, by chance, and it judged nothing.
for tries in 1 2 3 4 5; do
  rc=0
  "${locked[@]}" sudo -n timeout 90s unshare -n python3 -IuB "$here/cell_budget.py" "$@" --tries "$tries" > "$raw" < /dev/null || rc=$?
  [ "$rc" = 4 ] || break
done
printf 'rc=%s %s\n' "$rc" "$*" >&2
st=0
wire_judge "$out" "$out.raw" "${label:-$scenario}" "$label" "$rc" "$raw" scenario="$scenario" label="$label" || st=$?
[ "$st" -ne 0 ] || exit 0
case $rc in 1|2) exit "$rc" ;; *) exit 1 ;; esac
