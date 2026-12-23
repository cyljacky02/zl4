#!/usr/bin/env bash
# Process / Wire acceptance for #180, the send-only refusal of a B flow
# after the rollback (policy_update.py case send_refusal): a real send-side
# failure on the binary under test, made and lifted by route lookup in the
# case's own fresh network namespace. Linux guest only; needs passwordless
# sudo for `unshare -n`, plus setpriv, flock and iproute2.
#
#   bash test/wire/policy_send_refusal.sh <zl4 binary> <new output dir> [label] [runs]
#
# The wrapper is root only inside the new namespace, and only for this:
# before the driver starts it moves the `local` rule from preference 0 to
# 100 (so a rule may precede it), then serves two fixed commands from the
# unprivileged driver over a FIFO in a private directory:
#   block <port>  ip rule add pref 50 to 127.0.0.1/32 ipproto udp
#                 sport <port> dport 9202 prohibit
#                 (b2's port: every send from that one upstream socket to
#                 b2 fails at route lookup, nothing else changes)
#   restore       ip rule del pref 50
# Each answer (status and the namespace's rules) goes to ack.<n>. The
# driver and proxy run as the calling user without capabilities, under a
# watchdog. Nothing outside the namespace is touched; the namespace ends
# with the case. Rows go to <dir>/rows.jsonl (one per run, as wire_verdict.py
# judges it), identity to <dir>/identity.txt, raw driver output to
# <dir>/raw-send_refusal-<i>.out. Exit 1 if any row is not a pass.
set -euo pipefail
bin=$(realpath "$1")
out=$2
label=${3:-}
runs=${4:-1}
here=$(cd "$(dirname "$0")" && pwd)
. "$here/wire_verdict.sh"
# A passing row of this driver, declared as in policy_update.sh.
wire_shape=(--fields 'binary_version boot_id cleanup dir driver_nofile fault kernel logs machine netns
    observer_errors:empty role uid'
  --details 'ack active adapter admitted after after_refusal after_retry alive answered args at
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
  ip -V
  sha256sum "$bin" "$driver" "$here/policy_send_refusal.sh" "$here/wire_verdict.py" "$here/wire_verdict.sh"
  "$bin" -V
} > "$out/identity.txt"
fail=0 raw=$out/raw.now
for i in $(seq 1 "$runs"); do
  locked=(flock -x -w 1200 "$lock")
  [ "$lock" != none ] || locked=()
  rc=0
  "${locked[@]}" sudo -n timeout --kill-after=5 60s unshare -n bash -ec '
      ISOLATED_NET=$(readlink /proc/self/ns/net); export ISOLATED_NET
      [[ $ISOLATED_NET != $(readlink /proc/1/ns/net) ]]
      ip link set lo up
      ip rule add pref 100 lookup local
      ip rule del pref 0
      echo "rules at start: $(ip rule show | tr "\n" ";")" >&2
      d=$(mktemp -d /tmp/zl4-route-ctl.XXXXXX)
      trap "rm -rf \"$d\"" EXIT
      mkfifo -m 600 "$d/ctl"
      chown "$SUDO_UID:$SUDO_GID" "$d" "$d/ctl"
      chmod 700 "$d"
      exec 3<>"$d/ctl"
      ZL4_ROUTE_CTL=$d setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
        python3 -IuB "$0" "$@" &
      drv=$!
      line=
      while kill -0 "$drv" 2>/dev/null; do
        # A time-out may fall inside a command; what was read of it is kept.
        if ! IFS= read -r -t 0.2 -u 3 part; then
          line+=$part
        else
          read -r n cmd arg <<< "$line$part"
          line=
          [[ $n =~ ^[0-9]+$ ]] || continue
          st=1
          case $cmd in
            block) [[ $arg =~ ^[0-9]+$ ]] && ip rule add pref 50 to 127.0.0.1/32 ipproto udp sport "$arg" dport 9202 prohibit && st=0 ;;
            restore) ip rule del pref 50 && st=0 ;;
          esac
          printf "rc=%s %s\n" "$st" "$(ip rule show | tr "\n" ";")" > "$d/.ack"
          chown "$SUDO_UID:$SUDO_GID" "$d/.ack"
          mv "$d/.ack" "$d/ack.$n"
        fi
      done
      wait "$drv"
    ' "$driver" --bin "$bin" --case send_refusal --label "$label" > "$raw" 2>> "$out/stderr.log" || rc=$?
  # One judgement for every runner (wire_verdict.py).
  wire_judge "$out/rows.jsonl" "$out/raw-send_refusal-$i.out" send_refusal "$label" "$rc" "$raw" || fail=1
done
wire_rows "$out/rows.jsonl" "$runs" || fail=1
exit $fail
