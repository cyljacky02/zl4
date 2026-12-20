#!/usr/bin/env bash
# Process / Wire acceptance for #190 (listener withdrawal): every case of
# listener_withdrawal.py in its own fresh network namespace, the driver and
# every zl4 as the calling user without capabilities, each under a watchdog.
# Linux guest only; needs passwordless sudo for `unshare -n`, plus setpriv and
# flock. The inherited coverage cases also need IPv6, MPTCP (a non-TCP
# stream control) and libseccomp.so.2 (child-only option read failures).
#
#   bash test/wire/listener_withdrawal.sh <zl4 binary> <new output dir> [label] [case...]
#
# Rows go to <dir>/rows.jsonl, identity to <dir>/identity.txt, each case's
# configurations and zl4 logs to <dir>/<case>/. Exit 1 if any row is not a
# pass. Every case takes the guest's timing lock exclusively;
# ZL4_TIMING_LOCK=none when the caller already holds it.
set -euo pipefail
bin=$(realpath "$1")
out=$2
label=${3:-}
shift 3 || shift $#
here=$(cd "$(dirname "$0")" && pwd)
driver="$here/listener_withdrawal.py"
lock=${ZL4_TIMING_LOCK:-/tmp/zl4-167-timing.lock}
mkdir "$out"
out=$(realpath "$out")
{
  uname -a
  cat /proc/sys/kernel/random/boot_id
  python3 --version
  sha256sum "$bin" "$driver" "$here/listener_withdrawal.sh" "$here/control_retirement.py"
  "$bin" -V
} > "$out/identity.txt"
cases=("$@")
if [ ${#cases[@]} -eq 0 ]; then
  mapfile -t cases < <(python3 -IB "$driver" --list)
fi
[ ${#cases[@]} -gt 0 ] || { echo "no cases" >&2; exit 2; }
fail=0
for c in "${cases[@]}"; do
  locked=(flock -x -w 1200 "$lock")
  [ "$lock" != none ] || locked=()
  row=$("${locked[@]}" sudo -n timeout -k 5 90s unshare -n bash -ec '
      [[ $(readlink /proc/self/ns/net) != $(readlink /proc/1/ns/net) ]]
      ip link set lo up
      exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
        python3 -IuB "$0" "$@"
    ' "$driver" --bin "$bin" --case "$c" --label "$label" --root "$out/$c" 2>> "$out/stderr.log") || true
  # A watchdog kill or a crashed driver leaves no row: that is an error row.
  [ -n "$row" ] || row="{\"case\": \"$c\", \"label\": \"$label\", \"verdict\": \"error\", \"error\": \"no row (watchdog or driver crash)\"}"
  printf '%s\n' "$row" >> "$out/rows.jsonl"
  printf '%s\n' "$row" | python3 -IB "$driver" --summary
  case $row in *'"verdict": "pass"'*) ;; *) fail=1 ;; esac
done
exit $fail
