#!/usr/bin/env bash
# One #184 matched-cost step (calibration or row) in its own delegated
# ephemeral systemd scope and a fresh network namespace, under a watchdog.
#
#   bash test/wire/udp_matched_cost.sh OUT.jsonl LABEL WATCHDOG_S SCRIPT.py [ARGS...]
#
# The caller holds the guest's exclusive timing lock (never taken here, so
# locks never nest). The scope is transient: systemd removes it, with every
# cgroup leaf the step made, when the step exits. A step that prints no JSON
# (watchdog, crash) is recorded as invalid, never as a pass.
set -euo pipefail
out=$1 label=$2 wd=$3 script=$4; shift 4
unit="z184-${label//[^A-Za-z0-9-]/-}-$(date +%s)-$$"
set +e
row=$(sudo -n timeout --kill-after=5s "${wd}s" systemd-run --scope --quiet --collect --unit "$unit" \
        -p Delegate=yes -- unshare -n python3 -IuB "$script" "$@" < /dev/null)
rc=$?
set -e
[ -n "$row" ] || row="{\"invalid\":\"no output (watchdog or driver crash)\",\"rc\":$rc,\"label\":\"$label\"}"
printf '%s\n' "$row" >> "$out"
printf 'rc=%s %s %s\n' "$rc" "$label" "$unit" >&2
exit $rc
