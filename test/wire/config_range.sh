#!/usr/bin/env bash
# Process / Wire regression for #174 and #179 (an out-of-range duration or
# size is refused by -t, a start and a live update): every case of
# config_range.py in its own fresh network namespace under a watchdog, the
# proxy and driver as the calling user without capabilities and with
# no-new-privs. Linux guest only; needs passwordless sudo for `unshare -n`,
# plus setpriv, flock and python3.
#
#   bash test/wire/config_range.sh <zl4 binary> <new output dir> [label] [case...]
#
# Rows go to <dir>/rows.jsonl, identity to <dir>/identity.txt, each case's
# raw output to <dir>/raw-<case>.out. Exit 1 if any row is not a pass. Every
# case takes the guest's timing lock exclusively; ZL4_TIMING_LOCK=none when
# the caller already holds it.
set -euo pipefail
bin=$(realpath "$1")
out=$2
label=${3:-}
shift 3 || shift $#
here=$(cd "$(dirname "$0")" && pwd)
driver="$here/config_range.py"
lock=${ZL4_TIMING_LOCK:-/tmp/zl4-167-timing.lock}
mkdir "$out"
{
  uname -a
  cat /proc/sys/kernel/random/boot_id
  python3 --version
  setpriv --version
  sha256sum "$bin" "$driver" "$here/config_range.sh"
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
  rc=0
  raw=$("${locked[@]}" sudo -n timeout --kill-after=5 240s unshare -n bash -ec '
      ISOLATED_NET=$(readlink /proc/self/ns/net); export ISOLATED_NET
      [[ $ISOLATED_NET != $(readlink /proc/1/ns/net) ]]
      ip link set lo up
      exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
        env ISOLATED_NET="$ISOLATED_NET" python3 -IuB "$@"
    ' _ "$driver" --bin "$bin" --case "$c" --label "$label" 2>> "$out/stderr.log") || rc=$?
  printf '%s\n' "$raw" > "$out/raw-$c.out"
  # Exactly one JSON row for this case, and a pass only with driver status 0.
  row=$(printf '%s' "$raw" | python3 -IB "$driver" --validate "$c" "$label" "$rc")
  printf '%s\n' "$row" >> "$out/rows.jsonl"
  printf '%s\n' "$row" | python3 -IB "$driver" --summary
  case $row in *'"verdict": "pass"'*) ;; *) fail=1 ;; esac
done
n=$(wc -l < "$out/rows.jsonl")
[ "$n" -eq ${#cases[@]} ] || { echo "rows.jsonl has $n rows for ${#cases[@]} cases" >&2; fail=1; }
exit $fail
