#!/usr/bin/env bash
# Process / Wire acceptance for #174 (one run plan): every case of
# plan_wire.py in its own fresh network namespace, the proxy and driver as the
# calling user without capabilities, each under a watchdog. Linux guest only;
# needs passwordless sudo for `unshare -n`, plus strace, setpriv and flock.
#
#   bash test/wire/plan_wire.sh <zl4 binary> <new output dir> [label] [case...]
#
# Rows go to <dir>/rows.jsonl, identity to <dir>/identity.txt. Exit 1 if any
# row is not a pass. Timing cases take the guest's timing lock exclusively,
# the rest share it; ZL4_TIMING_LOCK=none when the caller already holds it.
set -euo pipefail
bin=$(realpath "$1")
out=$2
label=${3:-}
shift 3 || shift $#
here=$(cd "$(dirname "$0")" && pwd)
driver="$here/plan_wire.py"
lock=${ZL4_TIMING_LOCK:-/tmp/zl4-167-timing.lock}
mkdir "$out"
{
  uname -a
  cat /proc/sys/kernel/random/boot_id
  python3 --version
  strace -V | head -1
  sha256sum "$bin" "$driver" "$here/plan_wire.sh"
  "$bin" -V
} > "$out/identity.txt"
cases=("$@")
if [ ${#cases[@]} -eq 0 ]; then
  mapfile -t cases < <(python3 -IB "$driver" --list)
fi
[ ${#cases[@]} -gt 0 ] || { echo "no cases" >&2; exit 2; }
fail=0
for c in "${cases[@]}"; do
  case $c in rr_weights|deadline|deadline_default|health_rise|health_rise_default) mode=-x ;; *) mode=-s ;; esac
  locked=(flock "$mode" -w 1200 "$lock")
  [ "$lock" != none ] || locked=()
  row=$("${locked[@]}" sudo -n timeout 60s unshare -n bash -ec '
      ISOLATED_NET=$(readlink /proc/self/ns/net); export ISOLATED_NET
      [[ $ISOLATED_NET != $(readlink /proc/1/ns/net) ]]
      ip link set lo up
      exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
        python3 -IuB "$0" "$@"
    ' "$driver" --bin "$bin" --case "$c" --label "$label" 2>> "$out/stderr.log") || true
  # A watchdog kill or a crashed driver leaves no row: that is an error row.
  [ -n "$row" ] || row="{\"case\": \"$c\", \"label\": \"$label\", \"verdict\": \"error\", \"error\": \"no row (watchdog or driver crash)\"}"
  printf '%s\n' "$row" >> "$out/rows.jsonl"
  printf '%s\n' "$row" | python3 -IB "$driver" --summary
  case $row in *'"verdict": "pass"'*) ;; *) fail=1 ;; esac
done
exit $fail
