#!/usr/bin/env bash
# Process / Wire acceptance for #186 (udp_reply_identity.py).
#
#   udp_reply_identity.sh ZL4 OUT.jsonl [--phases wire,refusal,pressure] [gate options...]
#
# Run in a trusted, disposable Linux guest as a non-root user with
# passwordless sudo. One fresh, private network namespace under a watchdog;
# the driver builds its own anonymous namespaces inside it and starts the
# proxy as the invoking user with no supplementary groups. Nothing outside
# those namespaces changes, and no kernel module is loaded: the shaped
# pressure rows need sch_tbf already loaded, or they are reported invalid.
# Every run checks the kernel and boot it runs on. Appends one JSON record per
# check to OUT.jsonl. Exit 0 pass, 1 fail, 2 invalid (proves nothing).
set -uo pipefail
zl4=$(realpath "$1")
out=$(realpath -m "$2")
shift 2
here=$(dirname "$(realpath "$0")")
scratch=${GATE_TMP:-$(dirname "$out")}
mkdir -p "$scratch"
sudo -n GATE_TMP="$scratch" timeout --kill-after=10s "${GATE_TIMEOUT:-900}" unshare --net \
  python3 -IB "$here/udp_reply_identity.py" --binary "$zl4" --out "$out" \
    --expect-kernel "$(uname -r)" --expect-boot-id "$(cat /proc/sys/kernel/random/boot_id)" "$@"
rc=$?
echo "udp_reply_identity rc=$rc out=$out" >&2
exit $rc
