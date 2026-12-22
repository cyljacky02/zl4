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
cases=
# A passing row of this driver (wire_verdict.py): its outcome field if not
# `verdict`, and every other field a row and a check may carry.
wire_shape=(--outcome ok --fields 'backend_saw_close_before_term binary_sha256 client_closes_first drain_timeout_ms echo_ok end
    exit leftover_gone_ms listeners_seen_before log_drain_deadline log_draining log_fail_stop
    log_failed_after_serving log_refused_before_serving log_serving_receipts log_sq_refusals
    log_sq_refusals_in_drain log_tail mode peer_end peer_end_ms relay_echo_ok
    replacement_bind_refused sockets_left_at_exit sq_entries supervisor tcp_replacement_accepts
    tcp_replacement_bind_refused tcp_states_at_exit term_at_s term_phase_s term_to_exit_ms tick_ms
    tracer udp_listeners'
  --details 'clean end failstop')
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
if [ -z "$cases" ]; then
  # Every case, as the driver runs by itself: all 13, or the list was cut short.
  cases=$(python3 -IB "$driver" --list) || { echo "$driver --list failed: which cases there are is unknown" >&2; exit 2; }
  IFS=, read -ra listed <<< "$cases"
  [ ${#listed[@]} -eq 13 ] || { echo "$driver --list names ${#listed[@]} cases, want 13" >&2; exit 2; }
fi
raw=$(mktemp)
trap 'rm -f "$raw"' EXIT
rc=0
sudo -n timeout --kill-after=5 "${WATCHDOG:-600}" unshare -n bash -ec '
  [[ $(readlink /proc/self/ns/net) != $(readlink /proc/1/ns/net) ]]
  ip link set lo up
  exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
    python3 -IuB "$0" "$@"
' "$driver" "$(realpath "$1")" "${@:2}" > "$raw" || rc=$?
cat "$raw"
python3 -IB "$here/wire_verdict.py" stream "" "$rc" "$cases" "$rounds" "${wire_shape[@]}" < "$raw" >&2
