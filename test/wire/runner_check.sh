#!/usr/bin/env bash
# Process / Wire check of the wire drivers' proxy runner (runner_check.py).
# Linux guest only; needs strace, setpriv, flock, and for `pick` passwordless
# sudo for `unshare -n`, for `reuse` unprivileged user namespaces.
#
#   bash test/wire/runner_check.sh <zl4 binary> <runner .py> <new output dir> <label> <case> [driver args...]
#
# pick:  fresh network namespace, driver and proxy as the calling user with no
#        capabilities and no-new-privs (as plan_wire.sh).
# reuse: fresh user + pid + network namespace created by the calling user, no
#        sudo; the driver is uid 0 only inside it, so it may set ns_last_pid.
# Takes the guest's timing lock exclusively; ZL4_TIMING_LOCK=none when the
# caller already holds it. Exit 1 unless the row is a pass.
set -euo pipefail
bin=$(realpath "$1")
runner=$(realpath "$2")
out=$3
label=$4
case=$5
shift 5
here=$(cd "$(dirname "$0")" && pwd)
driver="$here/runner_check.py"
lock=${ZL4_TIMING_LOCK:-/tmp/zl4-167-timing.lock}
watchdog=${WATCHDOG:-600}
mkdir -p "$out"
{
  uname -a
  cat /proc/sys/kernel/random/boot_id
  python3 --version
  strace -V | head -1
  sha256sum "$bin" "$runner" "$driver" "$here/runner_check.sh"
  "$bin" -V
} > "$out/identity-$label-$case.txt"
locked=(flock -x -w 1200 "$lock")
[ "$lock" != none ] || locked=()
args=(--runner "$runner" --bin "$bin" --case "$case" --label "$label" "$@")
if [ "$case" = reuse ]; then
  row=$("${locked[@]}" env OUTER_UID="$(id -u)" timeout -k 5 "$watchdog" \
      unshare -U -r -n -p -f --mount-proc bash -ec '
      ISOLATED_NET=$(readlink /proc/self/ns/net); export ISOLATED_NET
      ip link set lo up
      python3 -IuB "$0" "$@"  # not exec: bash stays pid 1 and reaps
    ' "$driver" "${args[@]}" 2>> "$out/stderr.log") || true
else
  row=$("${locked[@]}" sudo -n timeout -k 5 "$watchdog" unshare -n bash -ec '
      ISOLATED_NET=$(readlink /proc/self/ns/net); export ISOLATED_NET
      [[ $ISOLATED_NET != $(readlink /proc/1/ns/net) ]]
      ip link set lo up
      exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
        python3 -IuB "$0" "$@"
    ' "$driver" "${args[@]}" 2>> "$out/stderr.log") || true
fi
[ -n "$row" ] || row="{\"case\": \"$case\", \"label\": \"$label\", \"verdict\": \"error\", \"error\": \"no row (watchdog or driver crash)\"}"
printf '%s\n' "$row" >> "$out/rows.jsonl"
printf '%s\n' "$row" | python3 -IBc 'import json,sys; r=json.loads(sys.stdin.read()); print(r["case"], r["label"], r["verdict"], "wrong_picks=%s not_exit_0=%s decoys_harmed=%s" % (r.get("wrong_picks"), r.get("not_exit_0"), r.get("decoys_harmed")), r.get("failed") or r.get("error") or "")'
case $row in *'"verdict": "pass"'*) ;; *) exit 1 ;; esac
