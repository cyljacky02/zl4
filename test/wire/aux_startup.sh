#!/usr/bin/env bash
# Process / Wire acceptance for #177 (required facilities work, or the start
# is refused): every case of aux_startup.py in its own fresh network
# namespace under a watchdog. Linux guest only; needs passwordless sudo for
# `unshare -n`, plus strace, setpriv, flock and python3.
#
#   bash test/wire/aux_startup.sh <zl4 binary> <new output dir> [label] [case...]
#
# The driver and the proxy run as the calling user with no-new-privs and no
# capabilities, with one scoped exception: `transparent` holds CAP_NET_ADMIN
# as an ambient capability for its positive control only; its faulted
# attempt clears it before strace starts. In each namespace the runner sets
# net.ipv4.ip_unprivileged_port_start to 1024 (a namespace-local sysctl), the
# precondition of `stats_denied`.
#
# Rows go to <dir>/rows.jsonl, identity to <dir>/identity.txt, each case's
# configs, logs and straces to <dir>/<case>/. Exit 1 if any row is not a
# pass. Every case takes the guest's timing lock exclusively;
# ZL4_TIMING_LOCK=none when the caller already holds it. DRIVER=<file> runs
# another driver of the same row format instead (stats_endpoint.py).
set -euo pipefail
bin=$(realpath "$1")
out=$2
label=${3:-}
shift 3 || shift $#
here=$(cd "$(dirname "$0")" && pwd)
driver=$(realpath "${DRIVER:-$here/aux_startup.py}")
lock=${ZL4_TIMING_LOCK:-/tmp/zl4-167-timing.lock}
mkdir "$out"
{
  uname -a
  cat /proc/sys/kernel/random/boot_id
  python3 --version
  strace -V | head -1
  setpriv --version
  sha256sum "$bin" "$driver" "$here/aux_startup.py" "$here/aux_startup.sh" "$here/plan_wire.py"
  "$bin" -V
} > "$out/identity.txt"
cases=("$@")
if [ ${#cases[@]} -eq 0 ]; then
  mapfile -t cases < <(python3 -IB "$driver" --list)
fi
[ ${#cases[@]} -gt 0 ] || { echo "no cases" >&2; exit 2; }
fail=0
for c in "${cases[@]}"; do
  caps=()
  [ "$c" != transparent ] || caps=(--inh-caps=+net_admin --ambient-caps=+net_admin)
  locked=(flock -x -w 1200 "$lock")
  [ "$lock" != none ] || locked=()
  rc=0
  raw=$("${locked[@]}" sudo -n timeout --kill-after=5 150s unshare -n bash -ec '
      ISOLATED_NET=$(readlink /proc/self/ns/net); export ISOLATED_NET
      [[ $ISOLATED_NET != $(readlink /proc/1/ns/net) ]]
      ip link set lo up
      sysctl -q -w net.ipv4.ip_unprivileged_port_start=1024
      keep=$1; ncaps=$2; shift 2
      caps=("${@:1:$ncaps}"); shift "$ncaps"
      exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs "${caps[@]}" \
        env KEEP_DIR="$keep" ISOLATED_NET="$ISOLATED_NET" python3 -IuB "$@"
    ' _ "$(realpath "$out")" "${#caps[@]}" "${caps[@]}" "$driver" --bin "$bin" --case "$c" --label "$label" 2>> "$out/stderr.log") || rc=$?
  printf '%s\n' "$raw" > "$out/raw-$c.out"
  # Exactly one JSON object for this case, and a passing verdict only with
  # driver status 0. Anything else (no row, extra lines, invalid JSON, the
  # wrong case, a status that contradicts the row) is an error row.
  row=$(printf '%s' "$raw" | python3 -IB "$driver" --validate "$c" "$label" "$rc")
  printf '%s\n' "$row" >> "$out/rows.jsonl"
  printf '%s\n' "$row" | python3 -IB "$driver" --summary
  case $row in *'"verdict": "pass"'*) ;; *) fail=1 ;; esac
done
# The rows file itself: one valid row per requested case, in order.
n=$(wc -l < "$out/rows.jsonl")
[ "$n" -eq ${#cases[@]} ] || { echo "rows.jsonl has $n rows for ${#cases[@]} cases" >&2; fail=1; }
exit $fail
