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
# check to OUT.jsonl. The records this run appended are then judged once
# (wire_verdict.py ledger: every check and precondition explicitly ok, at
# least one check, exactly one summary, last, whose counts and phases
# reconcile with the records) and the judged row goes to stderr. Exit 0 only
# for a pass; otherwise 2 when the driver said invalid, else 1.
set -uo pipefail
zl4=$(realpath "$1")
out=$(realpath -m "$2")
shift 2
here=$(dirname "$(realpath "$0")")
scratch=${GATE_TMP:-$(dirname "$out")}
mkdir -p "$scratch"
# A passing row of this driver (wire_verdict.py): its outcome field if not
# `verdict`, and every other field a row and a check may carry.
wire_shape=(--fields 'arch binary boot_id cmdline gate_sha256 gid kernel kernel_version pressure_cases python sha256
    uid version'
  --details 'accept_dad anyip arrived asymmetric at bad:empty bad_total:empty buffer_size client
    client_socket_drops counted counted_errors delta destinations dropped_on_wire elapsed_s exact
    expected extra:empty forwarding got have limits listener log log_tail metrics missing:empty
    offered other port_free prefix qdisc_drops reached reason replies reply_limit request_limit
    rp_filter sampled_bufs_held sent size socket_drops src status tag taken_in tracked_by
    unicast_verdict upstream_copies upstreams want want_at want_src')
phases=wire,refusal,pressure  # udp_reply_identity.py's default
args=("$@")
for ((i = 0; i < ${#args[@]}; i++)); do
  case ${args[i]} in
    --phases) phases=${args[i + 1]} ;;
    --phases=*) phases=${args[i]#--phases=} ;;
  esac
done
before=0
[ ! -e "$out" ] || before=$(wc -l < "$out")
sudo -n GATE_TMP="$scratch" timeout --kill-after=10s "${GATE_TIMEOUT:-900}" unshare --net \
  python3 -IB "$here/udp_reply_identity.py" --binary "$zl4" --out "$out" \
    --expect-kernel "$(uname -r)" --expect-boot-id "$(cat /proc/sys/kernel/random/boot_id)" "$@"
rc=$?
echo "udp_reply_identity rc=$rc out=$out" >&2
tail -n "+$((before + 1))" "$out" 2>/dev/null | python3 -IB "$here/wire_verdict.py" ledger "" "$rc" "$phases" "${wire_shape[@]}" >&2 && exit 0
[ "$rc" -eq 2 ] && exit 2
exit 1
