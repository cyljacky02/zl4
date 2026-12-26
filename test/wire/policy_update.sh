#!/usr/bin/env bash
# Process / Wire acceptance for #179 (routing-policy updates): every case of
# policy_update.py in its own fresh network namespace, the proxy and driver as the
# calling user without capabilities, each under a watchdog. Linux guest only;
# needs passwordless sudo for `unshare -n`, plus setpriv and flock.
#
#   bash test/wire/policy_update.sh <zl4 binary> <new output dir> [label] [case...]
#
# Rows go to <dir>/rows.jsonl, identity to <dir>/identity.txt, each case's raw
# driver output to <dir>/raw-<case>.out. Exit 1 if any row is not a pass. The
# runner keeps a row only as wire_verdict.py judges it: exactly one row for
# the case with explicit checks all ok, a pass only with driver status 0;
# anything else (watchdog, crash, extra output, a status that contradicts the
# row) is an error row.
# The driver's own offline controls (--selftest, in <dir>/selftest.out) run
# first and fail the run too; they read the repository's README.md, so a copy
# of test/wire needs it at the same place.
# send_refusal is not among these cases: policy_send_refusal.sh runs it, and
# a run of every case here says so in identity.txt and on stderr.
# Every case takes the guest's timing lock exclusively (health_delay is
# timed); ZL4_TIMING_LOCK=none when the caller already holds it for the whole
# phase.
#
# FAULT=<name> runs every case with one of the driver's controlled faults
# (policy_update.py OBSERVER_FAULTS, RUNNER_FAULTS): a negative control that
# must not pass. The label and identity say so.
set -euo pipefail
bin=$(realpath "$1")
out=$2
label=${3:-}
shift 3 || shift $#
here=$(cd "$(dirname "$0")" && pwd)
. "$here/wire_verdict.sh"
# A passing row of this driver (wire_verdict.py): its outcome field if not
# `verdict`, and every other field a row and a check may carry.
wire_shape=(--fields 'binary_version boot_id cleanup dir driver_nofile fault kernel logs machine netns
    observer_errors:empty role timed uid'
  --details 'ack active adapter admitted after after_refusal after_retry alive answered args asked at
    bad:empty before connections count counts datagrams deltas down_after_s during err exchanges
    extra:empty first first_stop_rc got h1 h2 held_state i_down i_pub inside io_errors kinds log
    lost_sends max_gap_ms metrics missing:empty mode new_keys now on_tuple other_state out owed
    payloads peer peer_resets ptrace rc receipts refused reply_from retry rss_anon_kb seen
    send_refused sent_bytes series spoof state strays:empty streams tcp threads took_s tries
    triggers udp unanswered unexplained:empty unledgered:empty want window_ms worker_held
    worker_serving workers')
driver="$here/policy_update.py"
lock=${ZL4_TIMING_LOCK:-/tmp/zl4-167-timing.lock}
mkdir "$out"
{
  uname -a
  cat /proc/sys/kernel/random/boot_id
  python3 --version
  sha256sum "$bin" "$driver" "$here/policy_update.sh" "$here/wire_verdict.py" "$here/wire_verdict.sh"
  "$bin" -V
} > "$out/identity.txt"
# A labelled test adapter (#180) says so in its identity and on every row.
if "$bin" -V | grep -q -- '-Dpolicy-hold-test'; then
  echo "ROLE: labelled test adapter (-Dpolicy-hold-test); not a release build" | tee -a "$out/identity.txt" >&2
  label="adapter:${label}"
fi
fault=${FAULT:-}
if [ -n "$fault" ]; then
  echo "ROLE: controlled fault $fault (negative control); must not pass" | tee -a "$out/identity.txt" >&2
  label="fault:${fault}:${label}"
fi
cases=("$@")
if [ ${#cases[@]} -eq 0 ]; then
  wire_cases "$driver" 18 || exit 2
  python3 -IB "$driver" --list-wrapped | sed 's/^/NOT RUN HERE: /' | tee -a "$out/identity.txt" >&2
fi
[ ${#cases[@]} -gt 0 ] || { echo "no cases" >&2; exit 2; }
fail=0 raw=$out/raw.now
python3 -IB "$driver" --selftest > "$out/selftest.out" 2>&1 || { echo "policy_update.py --selftest failed: $out/selftest.out" >&2; fail=1; }
for c in "${cases[@]}"; do
  locked=(flock -x -w 1200 "$lock")
  [ "$lock" != none ] || locked=()
  rc=0
  "${locked[@]}" sudo -n timeout --kill-after=5 60s unshare -n bash -ec '
      ISOLATED_NET=$(readlink /proc/self/ns/net); export ISOLATED_NET
      [[ $ISOLATED_NET != $(readlink /proc/1/ns/net) ]]
      ip link set lo up
      if [[ $* == *" --case together "* ]]; then
        sysctl -q -w net.ipv4.ip_local_port_range="40000 40255"
        # Replies of the busy listener leave at 256 kbit/s, the rest at once.
        bash "$(dirname "$0")/lo_steer.sh"
        tc qdisc add dev lo root handle 1: prio bands 4 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
        tc qdisc add dev lo parent 1:4 tbf rate 256kbit burst 1540 limit 1048576
        tc filter add dev lo parent 1: protocol ip u32 match ip protocol 17 0xff match ip sport 7801 0xffff flowid 1:4
      fi
      exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
        python3 -IuB "$0" "$@"
    ' "$driver" --bin "$bin" --case "$c" --label "$label" ${fault:+--fault "$fault"} > "$raw" 2>> "$out/stderr.log" || rc=$?
  # One judgement for every runner (wire_verdict.py): no row, extra output,
  # invalid JSON, another case, missing or failed checks, or a status that
  # contradicts the row is never a pass.
  wire_judge "$out/rows.jsonl" "$out/raw-$c.out" "$c" "$label" "$rc" "$raw" || fail=1
done
wire_rows "$out/rows.jsonl" ${#cases[@]} || fail=1
exit $fail
