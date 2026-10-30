#!/bin/bash
# The three-way: zl4 vs nginx (stream) vs haproxy (mode tcp), over a NIC.
# Runs on the LOAD host, like bench/nic.sh, and reuses its proxy-side control
# script; the contender is the case. Issue #40 holds the ground rules and the
# predictions; drive it through bench/threeway-rounds.sh, not directly, for
# the same fresh-invocation reason nic.sh is driven through nic-rounds.sh.
#
# Fairness is construction, not intent:
#   - same proxy box, same core budget: every contender is masked to cores
#     0..W-1 by nic-proxy.sh (`start` for zl4, `startproc` for the others),
#     with per-worker pinning inside the mask (zl4 `affinity on`, nginx
#     `worker_cpu_affinity auto`, haproxy `cpu-map`)
#   - same NIC state: swreset + driverdefault before EVERY run, so no
#     contender inherits another's leftovers and none is hand-tuned
#   - same backends, same generator layout, same knob parity — the config
#     templates (bench/conf/*-threeway.*) document the mapping knob by knob
#   - one contender at a time, rotated by the caller across invocations
#
# Usage: threeway.sh [workers]     PROXY=<vpc-ip> required.
#   WORKLOAD=rr|churn|bulk   what the generators run (default rr)
#   ORDER="zl4 nginx haproxy"  contenders, in the order run this invocation.
#               Eight more are accepted: `zl4b` is zl4 with `recv_bundle on`
#               (ADR-0020's rental row — everything else identical);
#               `zl4zc` is zl4 with `zerocopy_min 65536` on the listener
#               (issue #59's rows: the send copy) and `zl4zcb` is that plus
#               `recv_bundle on` (both levers); `zl4zc16` and `zl4zc32` are
#               zl4 with `zerocopy_min 16384` and `32768` (issue #65's
#               threshold rows, read beside `zl4zc`); `zl4zc32s8` uses the
#               same 32768 threshold with the experimental eight-slot binary
#               for issue #65's amended mechanism program; `zl4zcs8` is
#               `zl4zc`'s 65536 threshold on that eight-slot binary (issue
#               #77's NIC payoff contract); and
#               `zl4last` is zl4 again under a second name, so that a
#               rotation can run it first AND last and the two RESULTs
#               bound the box's drift over the invocation (issue #45 H4)
#   SS_SAMPLES=n  mid-run `ss -tin` samples of the proxy's relay sockets per
#               run (default 3 for rr, 0 otherwise): issue #45 step 2's
#               per-socket RTO evidence, beside the nstat deltas every run
#               now prints for both hosts
#   CONNS=n     connections per generator (rr, churn, bulk alike)
#   SIZE=n      rr payload bytes
#   BULK_MB=n   bulk bytes per generator, in MB — size it so a run lasts
#               about SECS at the throughput you expect
#   SECS=n REPEATS=n BACKENDS=n LOADGENS=n   as in nic.sh
#   SOURCE_REV=<40-hex>       required when ORDER includes an eight-slot
#                             contender (zl4zc32s8, zl4zcs8)
#   ZL4_S4=/remote/path ZL4_S8=/remote/path
#                             paired artifact paths; defaults beside RPROXY.
#                             Every four-slot zl4 row runs ZL4_S4 and every
#                             eight-slot row ZL4_S8, so the hashes a slot
#                             sitting records name the binary each row ran
#   BOOT_LOAD=<uuid> BOOT_PROXY=<uuid>
#                             required when ORDER includes zl4zcs8 (Issue 77
#                             NIC payoff): the hosts' boot IDs from the
#                             sitting's preconditions. Both hosts are read
#                             before and after every run, and every zl4 row's
#                             zc_slot_used_mask is checked against its layout
#
# Issue #40 requires at least one past-the-knee load point: run one full set
# of rotations at the standard CONNS and one at a CONNS known to sit past the
# knee (measured on the Linode rig: 128/generator was at the knee, 256 past
# it — re-find it on the box at hand, the knee moves with the hardware).
# Quote both; the "<85%: compare per_core" guard applies to the normal point,
# and the past-knee point is where the p99 tables earn their keep.
set -u

B=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$B/lib.sh"
BENCH=${BENCH:-$B/bench}
CONF=${CONF:-$B/conf/zl4-scale.conf}
NGXT=${NGXT:-$B/conf/nginx-threeway.conf}
HAPT=${HAPT:-$B/conf/haproxy-threeway.cfg}
SSH="ssh -o BatchMode=yes -o StrictHostKeyChecking=no"

: "${PROXY:?set PROXY to the VPC address of the proxy host}"
PROXY_SSH=${PROXY_SSH:-root@$PROXY}
RPROXY=${RPROXY:-/root/zl4-bench/nic-proxy.sh}
RPROBE=${RPROBE:-/root/zl4-bench/nic-probe.sh}
ZL4_S4=${ZL4_S4:-${RPROXY%/*}/zl4}
ZL4_S8=${ZL4_S8:-${RPROXY%/*}/zl4-s8}

for f in "$BENCH" "$CONF" "$NGXT" "$HAPT"; do
  [ -e "$f" ] || { echo "missing: $f" >&2; exit 1; }
done

NPROC=$(nproc)
W=${1:-8}
case "$W" in ''|*[!0-9]*) echo "workers must be a positive integer, got '$W'" >&2; exit 1 ;; esac
[ "$W" -ge 1 ] || { echo "workers must be at least 1, got $W" >&2; exit 1; }
BACKENDS=${BACKENDS:-$W}
LOADGENS=${LOADGENS:-$W}
for v in BACKENDS LOADGENS; do
  eval "n=\$$v"
  case "$n" in ''|*[!0-9]*) echo "$v must be a positive integer, got '$n'" >&2; exit 1 ;; esac
  [ "$n" -ge 1 ] || { echo "$v must be at least 1, got $n" >&2; exit 1; }
done
WORKLOAD=${WORKLOAD:-rr}
case "$WORKLOAD" in rr|churn|bulk) ;; *) echo "WORKLOAD must be rr, churn or bulk, got '$WORKLOAD'" >&2; exit 1 ;; esac
SECS=${SECS:-15}
CONNS=${CONNS:-48}
SIZE=${SIZE:-64}
BULK_MB=${BULK_MB:-256}
REPEATS=${REPEATS:-3}
ORDER=${ORDER:-"zl4 nginx haproxy"}
# The zl4 family: one generated config per knob combination, told apart by
# its directive(s) and startup proof. `zl4zc32s8` and `zl4zcs8` reuse the 32
# and 64 KiB configs with the separately built experimental eight-slot binary.
ZL4_MODES="zl4 zl4b zl4zc zl4zcb zl4zc16 zl4zc32 zl4zc32s8 zl4zcs8 zl4last"
is_zl4() { case " $ZL4_MODES " in *" $1 "*) return 0 ;; esac; return 1; }
for m in $ORDER; do
  case "$m" in nginx|haproxy) ;; *) is_zl4 "$m" || { echo "unknown contender '$m' in ORDER" >&2; exit 1; } ;; esac
done
SLOT_INTERVENTION=0
case " $ORDER " in *" zl4zc32s8 "*|*" zl4zcs8 "*) SLOT_INTERVENTION=1 ;; esac
if [ "$SLOT_INTERVENTION" = 1 ]; then
  : "${SOURCE_REV:?set SOURCE_REV to the exact 40-character source revision for the slot intervention}"
  [[ "$SOURCE_REV" =~ ^[0-9a-f]{40}$ ]] || { echo "SOURCE_REV must be a 40-character lowercase Git revision, got '$SOURCE_REV'" >&2; exit 1; }
fi
if [ "$WORKLOAD" = rr ]; then SS_SAMPLES=${SS_SAMPLES:-3}; else SS_SAMPLES=${SS_SAMPLES:-0}; fi
case "$SS_SAMPLES" in ''|*[!0-9]*) echo "SS_SAMPLES must be a non-negative integer, got '$SS_SAMPLES'" >&2; exit 1 ;; esac
# The samples are spaced SECS / (n + 1) apart so they fall inside the window;
# a spacing that rounds to zero would take every sample at t≈0 and call it
# mid-run, so it is refused rather than silently degraded.
SS_INTERVAL=$(( SECS / (SS_SAMPLES + 1) ))
if [ "$SS_SAMPLES" -gt 0 ] && [ "$SS_INTERVAL" -lt 1 ]; then
  echo "SECS=$SECS is too short for $SS_SAMPLES ss samples (spacing would be 0 s); raise SECS or set SS_SAMPLES=0" >&2; exit 1
fi

# Issue 77 NIC payoff contract, section 3 part 4: an invocation that runs
# zl4zcs8 reads both hosts' boot IDs before and after every run, against the
# preconditions' (E3), and checks every zl4 row's slot-use mask (E2). The
# expected IDs are checked here, before any host setup or contender runs.
PAYOFF=0
case " $ORDER " in *" zl4zcs8 "*) PAYOFF=1 ;; esac
if [ "$PAYOFF" = 1 ]; then
  for var in BOOT_LOAD BOOT_PROXY; do
    [[ "${!var:-}" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] \
      || { echo "!! NIC payoff sitting: set $var to that host's boot ID from the preconditions (got '${!var:-}')" >&2; exit 1; }
  done
fi

# This host's VPC address: what every contender's backend list points at.
# Taken from the route to the proxy rather than guessed, because these hosts
# also have a public interface and pointing the backends at that one would
# send every relayed byte out through the internet-facing path and quietly
# measure it.
SELF=${SELF:-$(ip -o -4 route get "$PROXY" 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i+1)}')}
[ -n "${SELF:-}" ] || { echo "could not determine this host's address toward $PROXY; set SELF" >&2; exit 1; }

layout_init 0 "$BACKENDS" "$LOADGENS"

echo "=== environment ==="
echo "load host  $(uname -r), $NPROC cores, vpc $SELF"
IFACE=$($SSH "$PROXY_SSH" "bash $RPROXY iface $PROXY") || { echo "cannot resolve proxy iface" >&2; exit 1; }
$SSH "$PROXY_SSH" "bash $RPROXY info $IFACE" | sed 's/^/proxy      /'
# The versions beside every number they produce. `nginx -v` and `haproxy -v`
# print to stderr and stdout respectively; capture both.
$SSH "$PROXY_SSH" "nginx -v 2>&1 | head -1; haproxy -v 2>&1 | head -1" | sed 's/^/contender  /'
if [ "$SLOT_INTERVENTION" = 1 ]; then
  BIN_HASHES=$($SSH "$PROXY_SSH" "sha256sum $ZL4_S4 $ZL4_S8") \
    || { echo "could not hash both slot-intervention artifacts" >&2; exit 1; }
  HASH4=$(awk 'NR == 1 { print $1 }' <<< "$BIN_HASHES")
  HASH8=$(awk 'NR == 2 { print $1 }' <<< "$BIN_HASHES")
  [[ "$HASH4" =~ ^[0-9a-f]{64}$ && "$HASH8" =~ ^[0-9a-f]{64}$ ]] \
    || { echo "did not receive both slot-intervention artifact hashes" >&2; exit 1; }
  [ "$HASH4" != "$HASH8" ] || { echo "four- and eight-slot artifacts have the same hash" >&2; exit 1; }
  echo "source     $SOURCE_REV"
  echo "artifacts  slots=4 sha256=$HASH4 path=$ZL4_S4"
  echo "artifacts  slots=8 sha256=$HASH8 path=$ZL4_S8"
fi
# Boot ids beside every number (issue #45 step 2, item d): boot-to-boot drift
# on identical kernels reached 25-33% on the 2026-09-02 rental, so a table is
# only comparable within one boot, and the id is what proves two logs share
# one. The proxy's kernel is already in its `info` block above.
echo "boot       load=$(cat "${BOOT_ID_FILE:-/proc/sys/kernel/random/boot_id}")  proxy=$($SSH "$PROXY_SSH" "cat /proc/sys/kernel/random/boot_id")"
echo "layout (load host): backends ${BE_CORE0}-$(( GEN_CORE0 - 1 ))  generators ${GEN_CORE0}-$(( NEEDED - 1 ))  spare $(( NPROC - NEEDED ))"
echo "load: $WORKLOAD, ${LOADGENS} generators x ${CONNS} conns, ${SECS}s, ${REPEATS} repeats per contender"
layout_check "$NPROC" "$W" "$W"
echo

ulimit -n 65535 2>/dev/null
sysctl -w net.core.somaxconn=16384 >/dev/null 2>&1
# On the PROXY host too, and checked: every contender's listen backlog is
# 16384 (the templates', and the `backlog 16384` appended to the zl4 config
# below), and somaxconn silently clamps whatever exceeds it — on stock Debian
# that is 4096, which would cap all three listeners and make the templates'
# parity claim a fiction. Load-host somaxconn matters only for the backends.
$SSH "$PROXY_SSH" "sysctl -w net.core.somaxconn=16384" >/dev/null \
  || { echo "could not set somaxconn on the proxy host" >&2; exit 1; }

# --- backends ----------------------------------------------------------------
BE=()
for i in $(seq 0 $(( BACKENDS - 1 ))); do
  taskset -c $(( BE_CORE0 + i )) "$BENCH" server "0.0.0.0:$(( 9500 + i ))" >/dev/null 2>&1 &
  BE+=($!)
done
sleep 1

cleanup() {
  kill "${BE[@]}" 2>/dev/null
  $SSH "$PROXY_SSH" "bash $RPROXY stop tw" >/dev/null 2>&1
}
trap cleanup EXIT INT TERM

# --- configs, generated here and copied over ---------------------------------
# The zl4 config goes through gen_conf like every other sweep. The nginx and
# haproxy templates get the same treatment in miniature: the parallelism knob
# and the server list are rewritten, nothing else — the templates stay the
# description of what runs.
gen_nginx() { # W OUT
  awk -v w="$1" -v nb="$BACKENDS" -v be="$SELF" '
    /^worker_processes / { print "worker_processes " w ";"; next }
    /^[[:space:]]*server 127\.0\.0\.1:9500;/ {
      for (i = 0; i < nb; i++) printf "        server %s:%d;\n", be, 9500 + i
      next
    }
    { print }
  ' "$NGXT" > "$2"
}
gen_haproxy() { # W OUT
  awk -v w="$1" -v nb="$BACKENDS" -v be="$SELF" '
    /^[[:space:]]*nbthread / { print "    nbthread " w; next }
    /^[[:space:]]*cpu-map /  { printf "    cpu-map auto:1/1-%d 0-%d\n", w, w - 1; next }
    /^[[:space:]]*maxconn /  { print "    maxconn " (20000 * w); next }
    /^[[:space:]]*server s0 / {
      for (i = 0; i < nb; i++) printf "    server s%d %s:%d\n", i, be, 9500 + i
      next
    }
    { print }
  ' "$HAPT" > "$2"
}

TMP=$(mktemp -d)
BE_HOST=$SELF gen_conf "$CONF" "$W" "$BACKENDS" 8400 9700 on "$TMP/threeway-zl4.conf"
# zl4's listener defaults to backlog 8192 (src/config.zig:55) where the other
# two templates say 16384; parity is by explicit directive, not by hoping the
# clamp evens it out. Inserted into the listen block — the directive is
# per-listener — rather than into the shared template, which every other
# sweep also reads.
sed -i '/^listen tcp/a\    backlog 16384' "$TMP/threeway-zl4.conf"
# `zl4b` is that file plus one directive, so the only difference between the
# two zl4 rows is the bundle flag — the same one-directive discipline nic.sh
# applies to `steer` and `napi`.
{ cat "$TMP/threeway-zl4.conf"; echo "recv_bundle on"; } > "$TMP/threeway-zl4b.conf"
# `zl4zc` is the zl4 file plus one per-listener directive, inserted into the
# listen block like `backlog` above; `zl4zcb` is that plus the bundle flag.
# 65536 is the README's "start around 64k": one measured value (issue #59).
sed '/^listen tcp/a\    zerocopy_min 65536' "$TMP/threeway-zl4.conf" > "$TMP/threeway-zl4zc.conf"
{ cat "$TMP/threeway-zl4zc.conf"; echo "recv_bundle on"; } > "$TMP/threeway-zl4zcb.conf"
# `zl4zc16` and `zl4zc32` are the same directive at the two thresholds below
# the README's (issue #65): with 32 KiB receive buffers, 32768 admits every
# send carrying one full buffer and 16384 the larger partial-buffer sends
# too; ADR-0023's 65536 row carried half the bytes. That is why the rows
# were run and not what they found — both lower thresholds carried a LOWER
# share than 65536 (ADR-0024). The contenders stay for reproduction.
sed '/^listen tcp/a\    zerocopy_min 16384' "$TMP/threeway-zl4.conf" > "$TMP/threeway-zl4zc16.conf"
sed '/^listen tcp/a\    zerocopy_min 32768' "$TMP/threeway-zl4.conf" > "$TMP/threeway-zl4zc32.conf"
gen_nginx "$W" "$TMP/threeway-nginx.conf"
gen_haproxy "$W" "$TMP/threeway-haproxy.cfg"
scp -q -o BatchMode=yes -o StrictHostKeyChecking=no "$TMP"/threeway-* "$PROXY_SSH:/tmp/" || { echo "scp of configs failed" >&2; exit 1; }
rm -rf "$TMP"

stop_proxy() { $SSH "$PROXY_SSH" "bash $RPROXY stop tw" >/dev/null 2>&1; }
# Every zl4-family contender starts the same way: its generated config, then
# zl4's own log line for each knob it carries, as for nic.sh's busy-poll
# cases. On rr the bundle and zero-copy counters stay zero by construction
# (64 B never spans a buffer or reaches the threshold), so without the line
# a variant's rr row could be a `zl4` row under another name. Whether bulk
# then crossed the zero-copy threshold is a separate check on the ops line.
start_zl4() { # MODE CONF [REQUIRED-LOG-LINE]...; ZL4_BIN overrides the binary
  local mode=$1 conf=$2 line start
  shift 2
  # A payoff row must run a -Dzc-slot-used-mask build. Its startup line says
  # so before the run, instead of a missing mask after it (NIC payoff E2).
  if [ "$PAYOFF" = 1 ]; then
    set -- "$@" 'zero-copy transmit: slot-use mask exported as zl4_zc_slot_used_mask'
  fi
  start="bash $RPROXY start tw /tmp/$conf $W"
  [ -n "${ZL4_BIN:-}" ] && start="$start $ZL4_BIN"
  $SSH "$PROXY_SSH" "$start" >/dev/null || return 1
  for line in "$@"; do
    $SSH "$PROXY_SSH" "grep -q '$line' /tmp/nic-tw.log" 2>/dev/null \
      || { echo "    !! $mode: zl4 did not report '$line'; dropping this run" >&2; stop_proxy; return 1; }
  done
}

ops_value() { # OPS-LINE KEY
  awk -v key="$2" '{
    for (i = 1; i <= NF; i++)
      if (index($i, key "=") == 1) { print substr($i, length(key) + 2); exit }
  }' <<< "$1"
}
is_uint() { case "$1" in ''|*[!0-9]*) return 1 ;; *) return 0 ;; esac; }

# Both hosts' boot IDs, read now and checked against the preconditions' (NIC
# payoff E3). Printed whatever they are, so the row keeps them. A failed read
# drops this run only; a changed ID drops this run and, since the expectation
# never moves, every later one.
boot_observe() { # MODE WHEN
  local load proxy
  load=$(cat "${BOOT_ID_FILE:-/proc/sys/kernel/random/boot_id}" 2>/dev/null)
  proxy=$(timeout 20 $SSH "$PROXY_SSH" "cat /proc/sys/kernel/random/boot_id" 2>/dev/null)
  echo "    boot $2 load=${load:-missing} proxy=${proxy:-missing}"
  boot_check "$BOOT_LOAD" "$BOOT_PROXY" "$load" "$proxy" && return 0
  echo "    !! FINDING $1: boot identity $2 the run: $BOOT_REASON — run dropped" >&2
  return 1
}

# --- one measurement ---------------------------------------------------------
run_once() {
  local mode=$1 rep=$2

  # Status 3: dropped by the boot identity check before anything ran.
  if [ "$PAYOFF" = 1 ]; then boot_observe "$mode" before || return 3; fi

  # Every run starts from the same NIC state, whoever ran before it.
  $SSH "$PROXY_SSH" "bash $RPROXY swreset $IFACE" >/dev/null 2>&1 \
    || { echo "    !! $mode: swreset failed on $IFACE — dropping this run" >&2; return 1; }
  $SSH "$PROXY_SSH" "bash $RPROBE driverdefault $IFACE" >/dev/null 2>&1 \
    || { echo "    !! $mode: driverdefault failed on $IFACE — dropping this run" >&2; return 1; }

  # The wall clock at this run's start, printed now rather than with the
  # rep's lines so that a dropped run carries it too: the proxy's archived
  # logs (nic-proxy.sh `archive_log`, issue #63) are named by their
  # last-write time on the proxy's clock, and this is what a row — or a
  # dropped run — is matched against; both hosts run NTP.
  local STARTED
  STARTED=$(date -u +%s)
  echo "    started  $STARTED ($(date -u -d "@$STARTED" +%FT%TZ), the load host's clock)"
  case "$mode" in
    zl4|zl4last) ZL4_BIN=$ZL4_S4 start_zl4 "$mode" threeway-zl4.conf || return 1 ;;
    zl4b)    ZL4_BIN=$ZL4_S4 start_zl4 "$mode" threeway-zl4b.conf 'recv bundles:' || return 1 ;;
    # The required lines prove both treatment dimensions from the process's
    # own startup summary: threshold and compiled notification-slot count.
    # Every row names its artifact, so a slot sitting's hashes cover it
    # (#89); ZL4_S4 defaults to nic-proxy.sh's own binary, so a sitting
    # without slot rows runs exactly what it ran before.
    zl4zc)   ZL4_BIN=$ZL4_S4 start_zl4 "$mode" threeway-zl4zc.conf 'zero-copy transmit: 4 notification slots per direction' 'zero-copy transmit: coalesced sends of 65536+' || return 1 ;;
    zl4zcb)  ZL4_BIN=$ZL4_S4 start_zl4 "$mode" threeway-zl4zcb.conf 'zero-copy transmit: 4 notification slots per direction' 'zero-copy transmit: coalesced sends of 65536+' 'recv bundles:' || return 1 ;;
    zl4zc16) ZL4_BIN=$ZL4_S4 start_zl4 "$mode" threeway-zl4zc16.conf 'zero-copy transmit: 4 notification slots per direction' 'zero-copy transmit: coalesced sends of 16384+' || return 1 ;;
    zl4zc32) ZL4_BIN=$ZL4_S4 start_zl4 "$mode" threeway-zl4zc32.conf 'zero-copy transmit: 4 notification slots per direction' 'zero-copy transmit: coalesced sends of 32768+' || return 1 ;;
    zl4zc32s8)
      ZL4_BIN=$ZL4_S8 start_zl4 "$mode" threeway-zl4zc32.conf 'zero-copy transmit: 8 notification slots per direction' 'zero-copy transmit: coalesced sends of 32768+' || return 1 ;;
    zl4zcs8)
      ZL4_BIN=$ZL4_S8 start_zl4 "$mode" threeway-zl4zc.conf 'zero-copy transmit: 8 notification slots per direction' 'zero-copy transmit: coalesced sends of 65536+' || return 1 ;;
    nginx)   $SSH "$PROXY_SSH" "bash $RPROXY startproc tw $W nginx -c /tmp/threeway-nginx.conf" >/dev/null || return 1 ;;
    haproxy) $SSH "$PROXY_SSH" "bash $RPROXY startproc tw $W haproxy -f /tmp/threeway-haproxy.cfg -db" >/dev/null || return 1 ;;
  esac

  # One tiny end-to-end exchange before the clock starts: a contender that is
  # up but not relaying would otherwise spend a whole measurement producing
  # zeros and a plausible-looking CPU line.
  if ! timeout 10 "$BENCH" rr "$PROXY:8400" 1 64 1 >/dev/null 2>&1; then
    echo "    !! $mode: smoke test failed — dropping this run" >&2
    stop_proxy; return 1
  fi

  local BE0 GEN0 BE1 GEN1
  BE0=$(cpu_busy $BE_CORE0 $BACKENDS)
  GEN0=$(cpu_busy $GEN_CORE0 $LOADGENS)
  $SSH "$PROXY_SSH" "bash $RPROXY snap tw 0 $W $IFACE" >/dev/null || { stop_proxy; return 1; }
  # Issue #45 step 2's discriminators, items (b) and (c): host-global TCP
  # counters on both hosts around the window, and mid-run socket samples on
  # the proxy. Each ssh is bounded; a failed snapshot drops the run, because
  # a tcp line missing from a past-knee row is the evidence the row exists
  # to carry. The sampler is spaced so its samples fall inside the window
  # (SECS is only the requested duration for rr and churn; bulk's window is
  # the transfer's, which is why it defaults to no samples there).
  timeout 20 $SSH "$PROXY_SSH" "bash $RPROXY tcpsnap tw 0" >/dev/null || { stop_proxy; return 1; }
  tcpsnap > /tmp/tw-tcp0
  [ -s /tmp/tw-tcp0 ] || { echo "    !! $mode: nstat produced nothing on the load host — dropping this run" >&2; stop_proxy; return 1; }
  if [ "$SS_SAMPLES" -gt 0 ]; then
    timeout 20 $SSH "$PROXY_SSH" "bash $RPROXY sssample tw $SS_SAMPLES $SS_INTERVAL" >/dev/null \
      || { echo "    !! $mode: could not start the ss sampler — dropping this run" >&2; stop_proxy; return 1; }
  fi

  # Bounded, all of them: rr and churn end themselves after SECS and bulk ends
  # at its byte count, but the bound is on the process under test and a hung
  # generator would otherwise hang the harness (the workflow-hang lesson).
  # An overrun is a FINDING, reported by the missing-output guard below.
  local BOUND=$(( SECS * 10 + 60 ))
  local P=()
  rm -f /tmp/tw-gen-*.txt
  for i in $(seq 0 $(( LOADGENS - 1 ))); do
    case "$WORKLOAD" in
      rr)    timeout "$BOUND" taskset -c $(( GEN_CORE0 + i )) "$BENCH" rr "$PROXY:8400" "$CONNS" "$SIZE" "$SECS" >/tmp/tw-gen-$i.txt 2>&1 & ;;
      churn) timeout "$BOUND" taskset -c $(( GEN_CORE0 + i )) "$BENCH" churn "$PROXY:8400" "$CONNS" "$SECS" >/tmp/tw-gen-$i.txt 2>&1 & ;;
      bulk)  timeout "$BOUND" taskset -c $(( GEN_CORE0 + i )) "$BENCH" bulk "$PROXY:8400" "$CONNS" $(( BULK_MB * 1024 * 1024 )) >/tmp/tw-gen-$i.txt 2>&1 & ;;
    esac
    P+=($!)
  done
  wait "${P[@]}"

  $SSH "$PROXY_SSH" "bash $RPROXY snap tw 1 $W $IFACE" >/dev/null || { stop_proxy; return 1; }
  BE1=$(cpu_busy $BE_CORE0 $BACKENDS)
  GEN1=$(cpu_busy $GEN_CORE0 $LOADGENS)
  timeout 20 $SSH "$PROXY_SSH" "bash $RPROXY tcpsnap tw 1" >/dev/null || { stop_proxy; return 1; }
  tcpsnap > /tmp/tw-tcp1
  [ -s /tmp/tw-tcp1 ] || { echo "    !! $mode: nstat produced nothing on the load host — dropping this run" >&2; stop_proxy; return 1; }
  # zl4's own counters, scraped while it is still up: bundle engagement and
  # span (ADR-0020's rental row; the fleet-kernel check reads the same
  # number), the must-stay-zero invariants, and #45's arena counters. A failed
  # scrape stays `?`; bulk rows are dropped below because issue #65's amended
  # program makes complete counter evidence a validity condition.
  local OPS="n/a"
  if is_zl4 "$mode"; then OPS=$(timeout 20 $SSH "$PROXY_SSH" "bash $RPROXY ops 9700" 2>/dev/null) || OPS="?"; fi

  local REP TCPP SSS
  REP=$($SSH "$PROXY_SSH" "bash $RPROXY report tw $W" 2>/dev/null) || { stop_proxy; return 1; }
  TCPP=$(timeout 20 $SSH "$PROXY_SSH" "bash $RPROXY tcpdelta tw" 2>/dev/null) || TCPP="?"
  SSS=
  [ "$SS_SAMPLES" -gt 0 ] && { SSS=$(timeout 20 $SSH "$PROXY_SSH" "bash $RPROXY sssummary tw" 2>/dev/null) || SSS="ss ?"; }
  stop_proxy

  # The slot-intervention contract makes counter completeness, histogram
  # identities, and health zeros row-validity conditions. Enforce them before
  # any RESULT can reach threeway-rounds.sh's aggregates. ZL4_BIN is selected
  # per mode above so the provenance hash names the binary actually run.
  local ZCS ZNS ZC_HIST NS_HIST BP FIELD METRIC_VALUE
  if is_zl4 "$mode" && [ "$WORKLOAD" = bulk ]; then
    if [ "$OPS" = "?" ] || [ "$OPS" = "n/a" ]; then
      echo "    !! FINDING $mode/bulk: complete ops scrape missing — run dropped" >&2
      return 1
    fi
    ZCS=$(ops_value "$OPS" zerocopy_sends)
    ZNS=$(ops_value "$OPS" zc_no_slot)
    ZC_HIST=$(ops_value "$OPS" zc_size_zc_count)
    NS_HIST=$(ops_value "$OPS" zc_size_no_slot_count)
    BP=$(ops_value "$OPS" backpressure)
    for METRIC_VALUE in "$ZCS" "$ZNS" "$ZC_HIST" "$NS_HIST" "$BP"; do
      is_uint "$METRIC_VALUE" || { echo "    !! FINDING $mode/bulk: malformed required ops field (ops: $OPS) — run dropped" >&2; return 1; }
    done
    if [ "$ZC_HIST" != "$ZCS" ] || [ "$NS_HIST" != "$ZNS" ]; then
      echo "    !! FINDING $mode/bulk: send-size histogram/scalar identity failed (zerocopy $ZC_HIST/$ZCS, no_slot $NS_HIST/$ZNS) — run dropped" >&2
      return 1
    fi
    for FIELD in zc_enomem zc_unreported stale_gen stale_free bundle_desync cq_overflow sq_full; do
      METRIC_VALUE=$(ops_value "$OPS" "$FIELD")
      if ! is_uint "$METRIC_VALUE" || [ "$METRIC_VALUE" -ne 0 ]; then
        echo "    !! FINDING $mode/bulk: required health counter $FIELD=${METRIC_VALUE:-missing} — run dropped" >&2
        return 1
      fi
    done
    case "$mode" in
      zl4|zl4last)
        [ "$ZNS" -eq 0 ] || { echo "    !! FINDING $mode/bulk: plain row reported zc_no_slot=$ZNS — run dropped" >&2; return 1; } ;;
      zl4zc|zl4zcb|zl4zc16|zl4zc32|zl4zc32s8|zl4zcs8)
        [ "$ZCS" -gt 0 ] || { echo "    !! FINDING $mode/bulk: zero-copy never engaged (ops: $OPS) — run dropped" >&2; return 1; } ;;
    esac
    LAST_BP=$BP
  fi

  # NIC payoff E2: every zl4 row carries a valid slot-use mask for its layout.
  # A valid eight-slot mask without an added slot is kept, not dropped: it
  # leaves that candidate unarmed (E4), which is a finding about the row.
  local MASK=
  if [ "$PAYOFF" = 1 ] && is_zl4 "$mode"; then
    if [ "$OPS" = "?" ] || [ "$OPS" = "n/a" ]; then
      echo "    !! FINDING $mode: no ops scrape, so zc_slot_used_mask is missing — run dropped" >&2
      return 1
    fi
    MASK=$(slot_mask_check "$mode" "$(ops_value "$OPS" zc_slot_used_mask)") || {
      echo "    !! FINDING $mode: $MASK — run dropped" >&2
      return 1
    }
  fi

  # Every generator must have produced its result line; a timed-out or crashed
  # one is missing evidence, not a zero, and the run is dropped as a FINDING.
  local UNIT DONE VALUE P99 ERRS
  case "$WORKLOAD" in
    rr)    UNIT="req/s" ;;
    churn) UNIT="conn/s" ;;
    bulk)  UNIT="MB/s" ;;
  esac
  DONE=$(grep -l " $UNIT" /tmp/tw-gen-*.txt 2>/dev/null | wc -l)
  if [ "$DONE" -ne "$LOADGENS" ]; then
    echo "    !! FINDING $mode/$WORKLOAD: only $DONE of $LOADGENS generators finished inside ${BOUND}s — run dropped" >&2
    return 1
  fi
  VALUE=$(cat /tmp/tw-gen-*.txt | awk -v u="$UNIT" '{for (i = 1; i < NF; i++) if ($(i+1) == u) s += $i} END {printf "%.0f", s}')
  # Worst over the generators, each percentile separately. #40 wants
  # p50/p99/p99.9 beside the throughput; rr prints all three, churn has no
  # p99.9, bulk has none. The `p99=` pattern cannot match inside `p99.9=` —
  # the next character there is a dot, not the equals the pattern requires.
  P99=$(cat /tmp/tw-gen-*.txt | sed -n 's/.*p99=\([0-9]*\)us.*/\1/p' | sort -n | tail -1)
  P99=${P99:-0}
  P50=$(cat /tmp/tw-gen-*.txt | sed -n 's/.*p50=\([0-9]*\)us.*/\1/p' | sort -n | tail -1)
  P50=${P50:-0}
  P999=$(cat /tmp/tw-gen-*.txt | sed -n 's/.*p99\.9=\([0-9]*\)us.*/\1/p' | sort -n | tail -1)
  P999=${P999:-0}
  ERRS=$(cat /tmp/tw-gen-*.txt | sed -n 's/.*errors=\([0-9]*\).*/\1/p' | awk '{s += $1} END {print s + 0}')

  local BEPCT GENPCT ELS
  # bulk's window is however long the transfer took, not SECS; the load-side
  # percentages use the proxy's measured window for every workload. A report
  # that did not carry a usable window is missing evidence, not a window of
  # SECS — substituting the requested duration would fabricate exactly the
  # denominator the per-core figure divides by.
  ELS=$(echo "$REP" | awk '/^PROXYCPU/ { printf "%d", $5 }')
  if [ "${ELS:-0}" -lt 1 ]; then
    echo "    !! FINDING $mode/$WORKLOAD: report carried no usable window (elapsed '$ELS') — run dropped" >&2
    return 1
  fi
  BEPCT=$(( 100 * (BE1 - BE0) / (BACKENDS * ELS * 100) ))
  GENPCT=$(( 100 * (GEN1 - GEN0) / (LOADGENS * ELS * 100) ))

  # The generators' own lines, verbatim, into this invocation's log: they are
  # the raw evidence (#40 wants the raw logs landed with the data), and the
  # per-generator p50/p99/p99.9 cannot be recomputed from the worst-of
  # summary once /tmp is gone.
  sed 's/^/      gen /' /tmp/tw-gen-*.txt
  echo "    rep $rep  total=$VALUE $UNIT  worst p50=${P50}us p99=${P99}us p99.9=${P999}us  errors=$ERRS"
  echo "    ops      $OPS"
  if [ -n "$MASK" ]; then
    echo "    slot_mask $MASK"
    # The E4 note belongs to a row that stands: run_case prints it only once
    # the row has survived every check, its after-read included.
    case "$mode" in
      zl4zc32s8|zl4zcs8) slot_mask_high "$MASK" \
        || LAST_NOTE="        !! $mode: slot mask $MASK shows no added-slot use: the row stands, but leaves the candidate unarmed (NIC payoff E4)" ;;
    esac
  fi
  echo "    tcp_proxy $TCPP"
  echo "    tcp_load  $(tcpdelta /tmp/tw-tcp0 /tmp/tw-tcp1)"
  [ -n "$SSS" ] && echo "$SSS" | sed 's/^/    /'
  echo "$REP" | grep -E '^PROXYCPU' | awk '{printf "    proxy    %s/%s jiffies (%s%% of its cores) over %ss\n", $2, $3, $4, $5}'
  echo "$REP" | grep -E '^PROXYSPREAD' | sed 's/^PROXYSPREAD/    workers /'
  echo "$REP" | grep -E '^PROXYHOST' | sed 's/^PROXYHOST/    hostcpu /'
  echo "$REP" | grep -E '^PROXYRX' | sed 's/^PROXYRX/    net_rx  /'
  echo "    backends ${BEPCT}% of ${BACKENDS} cores"
  echo "    gens     ${GENPCT}% of ${LOADGENS} cores"

  # Work per core-second of proxy CPU: the primary comparison (ADR-0016), for
  # the same reason as nic.sh — at a fixed concurrency, throughput ranks
  # contenders by latency at this load point, while this ranks them by how
  # much work they get from a core.
  local EFF
  EFF=$(echo "$REP" | awk -v t="$VALUE" '
    /^PROXYCPU/ { used = $2; el = $5 }
    END { printf "%.0f", (used > 0 && el > 0 ? t * el * 100 / used : 0) }')
  echo "    per_core ${EFF} ${UNIT} per core of proxy cpu"

  local DEFECT=0
  if [ "$ERRS" -gt 0 ]; then
    echo "        !! $ERRS errors: run dropped, not aggregated"
    DEFECT=1
  fi
  [ "$BEPCT" -ge 90 ] && echo "        !! backends saturated: this is a backend measurement, not a proxy one"
  [ "$GENPCT" -ge 90 ] && echo "        !! generators saturated: offered load may be harness-bound"
  local PCPU
  PCPU=$(echo "$REP" | sed -n 's/^PROXYCPU [0-9]* [0-9]* \([0-9]*\).*/\1/p')
  PCPU=${PCPU:-0}
  [ "$PCPU" -lt 85 ] && echo "        !! proxy at ${PCPU}% of its cores: compare per_core, not throughput"

  [ "$DEFECT" = 0 ] || return 2
  LAST_VALUE=$VALUE
  LAST_EFF=$EFF
  LAST_P50=$P50
  LAST_P99=$P99
  LAST_P999=$P999
  LAST_CPU=$PCPU
  LAST_MASK=$MASK
  return 0
}

# --- one contender: repeat, then emit a single median ------------------------
# One RESULT per contender per INVOCATION, from the median of the repeats —
# the contract nic.sh emits for nic-rounds.sh, for the same reason: one per
# repeat would let threeway-rounds.sh count correlated repeats as independent
# samples and report a min-max spread diluted by exactly the
# within-invocation correlation it exists to see past.
median_of() {
  printf '%s\n' "$@" | sort -n | awk '{ a[NR] = $1 }
    END { if (NR % 2) print a[(NR + 1) / 2]; else printf "%.0f\n", (a[NR / 2] + a[NR / 2 + 1]) / 2 }'
}

run_case() {
  local mode=$1 r values=() effs=() p50s=() p99s=() p999s=() cpus=() bps=() masks=()
  echo "  contender $mode ($WORKLOAD)"
  for r in $(seq 1 "$REPEATS"); do
    LAST_VALUE=; LAST_EFF=; LAST_P50=; LAST_P99=; LAST_P999=; LAST_CPU=; LAST_BP=; LAST_MASK=; LAST_NOTE=
    run_once "$mode" "$r"
    local status=$?
    # NIC payoff E3: every run that passed its before-read gets an after-read
    # however it ended, so a reboot that broke the run mid-way is recorded on
    # the row it broke, even on a sitting's last row.
    if [ "$PAYOFF" = 1 ] && [ "$status" != 3 ]; then
      if ! boot_observe "$mode" after && [ "$status" = 0 ]; then status=4; fi
    fi
    case $status in
      0) values+=("$LAST_VALUE"); effs+=("$LAST_EFF"); p50s+=("$LAST_P50")
         p99s+=("$LAST_P99"); p999s+=("$LAST_P999"); cpus+=("$LAST_CPU")
         [ -n "$LAST_BP" ] && bps+=("$LAST_BP")
         [ -n "$LAST_MASK" ] && masks+=("$LAST_MASK")
         [ -n "$LAST_NOTE" ] && echo "$LAST_NOTE" ;;
      1) echo "!! $mode rep $r did not run to completion; dropped" >&2 ;;
      2) ;;  # a defect the run already explained on stdout
      3) echo "!! $mode rep $r failed its boot identity check before running; dropped" >&2 ;;
      4) echo "!! $mode rep $r failed its boot identity check after running; dropped" >&2 ;;
    esac
  done
  if [ ${#values[@]} -eq 0 ]; then
    echo "!! $mode: every repeat was dropped; no RESULT emitted" >&2
    echo
    return
  fi
  echo "RESULT $mode $(median_of "${values[@]}")"
  echo "RESULTEFF $mode $(median_of "${effs[@]}")"
  if [ "$WORKLOAD" != bulk ]; then
    echo "RESULTP50 $mode $(median_of "${p50s[@]}")"
    echo "RESULTP99 $mode $(median_of "${p99s[@]}")"
    # churn prints no p99.9; an all-zero median would read as a superb tail.
    [ "$WORKLOAD" = rr ] && echo "RESULTP999 $mode $(median_of "${p999s[@]}")"
  fi
  echo "RESULTCPU $mode $(median_of "${cpus[@]}")"
  [ ${#bps[@]} -gt 0 ] && echo "RESULTBP $mode $(median_of "${bps[@]}")"
  # One slot-use mask per surviving run, never merged: E4 asks it of every
  # clean row, so a median or a union would hide a run without added slots.
  [ ${#masks[@]} -gt 0 ] && echo "RESULTMASK $mode ${masks[*]}"
  echo
}

# --- the rotation ------------------------------------------------------------
for mode in $ORDER; do
  run_case "$mode"
done
