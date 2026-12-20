#!/usr/bin/env bash
# One Process / Wire row of udp_retention.py (#184) in a fresh network
# namespace with a watchdog. Trusted disposable Linux guest only; needs
# passwordless sudo for `unshare -n`, plus ip, tc, ss, setpriv and flock.
#
#   bash test/wire/udp_retention.sh OUT.jsonl BINARY ARM SCENARIO [--label L]
#
# Takes the guest's timing lock exclusively; ZL4_TIMING_LOCK=none when the
# caller already holds it, so locks never nest. A row the driver did not
# print (watchdog, crash) is recorded as invalid, never as a pass.
set -euo pipefail
out=$1; shift
here=$(cd "$(dirname "$0")" && pwd)
lock=${ZL4_TIMING_LOCK:-/tmp/zl4-167-timing.lock}
locked=(flock -x -w 1200 "$lock")
[ "$lock" != none ] || locked=()
set +e
row=$("${locked[@]}" sudo -n timeout 90s unshare -n python3 -IuB "$here/udp_retention.py" "$@" < /dev/null)
rc=$?
set -e
[ -n "$row" ] || row="{\"invalid\":\"no output (watchdog or driver crash)\",\"rc\":$rc,\"args\":\"$*\"}"
printf '%s\n' "$row" >> "$out"
printf 'rc=%s %s\n' "$rc" "$*" >&2
exit $rc
