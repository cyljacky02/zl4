#!/bin/bash
# Runs ON the proxy host, alongside nic-proxy.sh. Answers the receive-steering
# questions nic-proxy.sh cannot: it samples NET_RX softirqs per CPU, and the
# open question is per QUEUE. Those are different observables — the harness pins
# two queues onto each worker core, so a per-CPU histogram sums the pair and can
# hide a wildly uneven per-queue one. That is exactly what it did in the
# 2026-08-30 logs, where "cores 8-15 take zero" read as "queues 8-15 are idle"
# and the IRQ dump showed all sixteen carrying millions.
#
# Everything here is read-only except `driverdefault`, `xpsoff` and `xpson`,
# which are named for what they write.
#
# Snapshots keep the RAW text of /proc/interrupts and `ethtool -S` rather than a
# parsed summary, because the parse is the part most likely to be wrong and the
# raw bytes are what a later re-reading needs.
#
# Subcommands:
#   feat                        virtio feature bitmap + whether RSS is negotiated
#   state <iface>               XPS map, IRQ affinity wanted vs effective, RPS
#   driverdefault <iface>       bounce the channel count so virtnet_set_affinity
#                               reinstalls the driver's own IRQ hints and 1:1
#                               XPS map, then ASSERT the map is back. This is
#                               NOT what nic-proxy.sh's `untune` leaves behind:
#                               that clears XPS by hand and never restores it,
#                               so `baseline` runs with XPS OFF rather than at
#                               the driver default.
#   xpsoff <iface>              clear every tx queue's xps_cpus
#   xpson <iface>               install a 1:1 cpu-to-queue xps map
#   qsnap <tag> <phase> <iface> raw per-queue counters
#   qreport <tag> <iface>       deltas between phase 0 and phase 1
set -u

cmd=${1:-}
shift || true

# The interface's own PCI device, so a two-NIC host does not get the public
# interface's queues counted into this one's. nic-proxy.sh scopes its IRQ writes
# the same way and for the same reason.
vdev() { basename "$(readlink -f "/sys/class/net/$1/device" 2>/dev/null)" 2>/dev/null; }

# Transmit queue indices in NUMERIC order. Every caller here needs this and none
# of them may use glob order: `tx-*` sorts tx-0 tx-1 tx-10 ... tx-2, and a
# counter over that order mismaps half the queues. That defect survived a whole
# measured run of this benchmark once, so it gets one implementation rather than
# four spellings.
txq() { ls -d /sys/class/net/"$1"/queues/tx-* 2>/dev/null | sed 's/.*tx-//' | sort -n; }
rxq() { ls -d /sys/class/net/"$1"/queues/rx-* 2>/dev/null | sed 's/.*rx-//' | sort -n; }

# The queue count the interface is CURRENTLY set to, which is the second
# `Combined:` in `ethtool -l` output — the first is the pre-set maximum.
curq() { ethtool -l "$1" 2>/dev/null | awk '/^Current hardware settings:/ { cur = 1 } cur && /^Combined:/ { print $2; exit }'; }
maxq() { ethtool -l "$1" 2>/dev/null | awk '/^Pre-set maximums:/ { pre = 1 } pre && /^Combined:/ { print $2; exit }'; }

# The queue count the driver picks at boot: the device's maximum, capped at the
# online CPU count — virtnet_probe, "Enable multiqueue by default"
# (drivers/net/virtio_net.c:6966-6970 at master 08dbfad3; identical at v6.12).
#
# `driverdefault` restores THIS, not the current count. An earlier version
# restored the current count, which was right only while no case ever changed
# it: with a case that cuts the count to the worker count (`q8`), restoring
# "current" would leave `stock` at eight queues under the driver's
# two-CPUs-per-queue map and report that as the untouched box.
#
# The CPU count is the ONLINE set, as the driver's num_online_cpus() sees it,
# not `nproc`, which reports the calling shell's affinity mask and is narrower
# on any host that pins its sessions.
ncpu_online() { getconf _NPROCESSORS_ONLN 2>/dev/null || nproc; }
bootq() {
  local m n
  m=$(maxq "$1"); n=$(ncpu_online)
  [ -n "${m:-}" ] || return 1
  if [ "$m" -le "$n" ]; then echo "$m"; else echo "$n"; fi
}

case "$cmd" in

feat)
  # One character per feature bit, low bit first, over 64 bits (`features_show`,
  # drivers/virtio/virtio.c). These are the NEGOTIATED bits, not the offered
  # ones, so a 0 means "this guest is not using it" and cannot by itself
  # distinguish "the host never offered it" from "the driver declined it".
  # Bits at or above 64 — RSS_CONTEXT is 64 — are not in this file at all, so
  # their absence here proves nothing about them.
  for d in /sys/bus/virtio/devices/virtio*; do
    [ -r "$d/features" ] || continue
    f=$(cat "$d/features")
    echo "== $(basename "$d")  device=$(cat "$d/device" 2>/dev/null)  bits=${#f}"
    echo "   $f"
    echo "   MQ(22)=${f:22:1} NOTF_COAL(53)=${f:53:1} HASH_REPORT(57)=${f:57:1} RSS(60)=${f:60:1}"
  done
  ;;

state)
  IF=$1
  V=$(vdev "$IF")
  echo "iface=$IF vdev=$V cores=$(nproc)"
  echo "--- ethtool -i ---";  ethtool -i "$IF" 2>&1 | sed 's/^/  /'
  echo "--- ethtool -l ---";  ethtool -l "$IF" 2>&1 | sed 's/^/  /'
  # Captured in FULL, header line included. `RX flow hash indirection table for
  # eth1 with 16 RX ring(s):` followed by `Operation not supported` is ethtool
  # rendering indir_size == 0; a bare `Cannot get RX flow hash indir size...`
  # would mean the ioctl itself failed. Only the full text tells them apart.
  echo "--- ethtool -x (FULL) ---"
  ethtool -x "$IF" 2>&1 | sed 's/^/  /'
  echo "--- ethtool -n rx-flow-hash tcp4 ---"
  ethtool -n "$IF" rx-flow-hash tcp4 2>&1 | sed 's/^/  /'
  echo "--- ethtool -c (coalescing) ---"
  ethtool -c "$IF" 2>&1 | head -20 | sed 's/^/  /'
  echo "--- xps ---"
  # Sorted numerically, not by glob order: `tx-*` sorts tx-0 tx-1 tx-10 ... tx-2,
  # and reading them in that order is how the mismap that spoiled the last run's
  # `affinity` case stayed invisible in the logs it was recorded in.
  for q in $(txq "$IF"); do
    p=/sys/class/net/$IF/queues/tx-$q
    echo "  tx-$q xps_cpus=$(cat "$p/xps_cpus" 2>/dev/null) xps_rxqs=$(cat "$p/xps_rxqs" 2>/dev/null)"
  done
  echo "--- rps ---"
  for q in $(rxq "$IF"); do
    echo "  rx-$q rps_cpus=$(cat /sys/class/net/"$IF"/queues/rx-$q/rps_cpus 2>/dev/null)"
  done
  echo "--- irq affinity (wanted vs effective) ---"
  awk -F: -v d="$V" '$0 ~ d "-(input|output)\\." { gsub(/ /, "", $1); print $1, $NF }' /proc/interrupts \
  | while read -r irq name; do
      echo "  $name irq=$irq want=$(cat /proc/irq/"$irq"/smp_affinity_list 2>/dev/null) eff=$(cat /proc/irq/"$irq"/effective_affinity_list 2>/dev/null)"
    done
  echo "--- irqbalance ---"
  if pgrep -x irqbalance >/dev/null; then echo "  RUNNING"; else echo "  not running"; fi
  ;;

driverdefault)
  # virtnet_set_affinity installs BOTH the IRQ affinity hints and the driver's
  # own 1:1 CPU-to-queue XPS map, and it runs when the channel count CHANGES.
  #
  # Setting the count to the value it already holds does NOT run it. Measured on
  # this host 2026-08-30: XPS cleared by hand, `ethtool -L eth1 combined 16` on
  # an interface already at 16, XPS still all zeros; `combined 8` then `combined
  # 16` brought the 1:1 map straight back. The skip is not the driver's —
  # `virtnet_set_channels` calls `virtnet_set_affinity` unconditionally — it is
  # the ethtool core's, on both user-space paths: netlink `ethnl_set_channels`
  # returns 0 when nothing changed (net/ethtool/channels.c:134 at master
  # 08dbfad3) and the ioctl path `ethtool_set_channels` does the same
  # (net/ethtool/ioctl.c:2279-2283). An unchanged count never reaches the
  # driver. So the count is bounced through BOOTQ-1 to force the reinstall.
  #
  # This is not a detail. `nic-proxy.sh untune` calls `ethtool -L combined
  # $MAXQ` on an interface already at $MAXQ and then clears XPS by hand, so its
  # ethtool call reinstalls nothing and the clear is permanent for the rest of
  # the boot. `baseline` therefore runs with XPS OFF, not at the driver default,
  # and an earlier version of THIS subcommand had the same bug — it reported
  # "driver default restored" over four measured runs that were all XPS-off.
  IF=$1
  # irqbalance is stopped here as well as in `tune`, so the `stock` case does
  # not differ from the tuned cases in whether a daemon is drifting IRQs
  # underneath it. `tune` stops it and never restarts it, so without this line
  # only a `stock` that ran before the session's first `tune` would see it
  # running — which is one case in one round of the rotation, and the kind of
  # asymmetry that shows up as an unexplained outlier in exactly one round.
  if pgrep -x irqbalance >/dev/null; then
    systemctl stop irqbalance 2>/dev/null || pkill -x irqbalance 2>/dev/null
    echo "  stopped irqbalance"
  fi
  CURQ=$(curq "$IF")
  BOOTQ=$(bootq "$IF")
  if [ -z "${BOOTQ:-}" ] || [ "$BOOTQ" -le 1 ]; then
    echo "!! boot queue count ${BOOTQ:-unknown} on $IF (current ${CURQ:-unknown}): cannot bounce the channel count, XPS NOT reinstalled" >&2
    exit 1
  fi
  # Whatever the current count, the second call is a change: from BOOTQ the
  # pair is BOOTQ-1 then BOOTQ; from a cut count it is a step up to BOOTQ-1
  # (a no-op only if already there) and then the step to BOOTQ.
  #
  # ethtool's exit status is checked, not piped away. A failed bounce after a
  # tuned case leaves that case's map in place, and `affinity`'s map has
  # sixteen non-empty entries too — it would have passed the non-emptiness
  # check an earlier version of this subcommand used, and `stock` would have
  # been `affinity`.
  for q in $(( BOOTQ - 1 )) "$BOOTQ"; do
    if ! out=$(ethtool -L "$IF" combined "$q" 2>&1); then
      echo "!! ethtool -L $IF combined $q failed: $out" >&2
      echo "!! the count is wherever that left it — do not read any run made in this state" >&2
      exit 1
    fi
    [ -n "$out" ] && echo "  $out"
  done
  # Assert IDENTITY with the driver's map, not merely that a map exists.
  # virtnet_set_affinity gives queue i the next stride + (i < stragglers)
  # consecutive online CPUs, stride = ncpu / queues, stragglers = ncpu % queues
  # (drivers/net/virtio_net.c:3989-4008 at master 08dbfad3) — 1:1 when queues
  # equal CPUs. "driver default restored" printed over a NIC that was still
  # XPS-off is how four runs of this experiment came to be labelled as
  # something they were not; a map that is merely non-empty is the same
  # mistake one step later. Every queue up to BOOTQ must be present as well:
  # after a case that cut the count, the queues above it were removed from
  # sysfs and come back only if the driver really re-ran its setup.
  NCPU=$(ncpu_online)
  if [ "$NCPU" -gt 32 ]; then
    echo "!! $NCPU cpus exceeds the single-word mask this compares; asserting non-empty maps only" >&2
  fi
  STRIDE=$(( NCPU / BOOTQ )); [ "$STRIDE" -lt 1 ] && STRIDE=1
  STRAG=$(( NCPU >= BOOTQ ? NCPU % BOOTQ : 0 ))
  MAP=""; BAD=0; SEEN=0; start=0
  for q in $(txq "$IF"); do
    # sysfs prints the mask zero-padded and comma-grouped; compare canonical hex.
    have=$(tr -d ',' < /sys/class/net/"$IF"/queues/tx-"$q"/xps_cpus 2>/dev/null | sed 's/^0*//')
    MAP="$MAP tx-$q=${have:-0}"
    SEEN=$(( SEEN + 1 ))
    size=$(( STRIDE + (q < STRAG ? 1 : 0) ))
    if [ "$NCPU" -le 32 ]; then
      want=$(printf '%x' $(( ((1 << size) - 1) << start )))
      [ "${have:-0}" = "$want" ] || BAD=$(( BAD + 1 ))
    else
      [ -n "$have" ] || BAD=$(( BAD + 1 ))
    fi
    start=$(( start + size ))
  done
  if [ "$SEEN" -eq "$BOOTQ" ] && [ "$BAD" -eq 0 ]; then
    echo "driver default restored on $IF (combined=$BOOTQ, was ${CURQ:-unknown}); xps:$MAP"
  else
    echo "!! $IF: bounced the channel count to $BOOTQ and the map is not the driver's ($SEEN tx queues, $BAD not the driver's mask):$MAP" >&2
    echo "!! do not read any run made in this state" >&2
    exit 1
  fi
  ;;

xpsoff)
  IF=$1
  n=0
  for q in /sys/class/net/"$IF"/queues/tx-*; do
    [ -w "$q/xps_cpus" ] && echo 0 > "$q/xps_cpus" 2>/dev/null && n=$(( n + 1 ))
  done
  echo "xps cleared on $n tx queues of $IF"
  ;;

# Install a 1:1 CPU-to-queue XPS map explicitly.
#
# NOT because the driver lacks one — it installs exactly this map at boot
# (measured 2026-08-30: a fresh boot reads tx-0=0001 ... tx-15=8000). This
# exists because once anything has cleared XPS by hand, `driverdefault` is the
# only way back, and an experiment should be able to state the map it ran under
# rather than inherit whatever the previous case left.
#
# Without a map, transmit-queue selection falls through to `skb_tx_hash`, which
# hashes the socket's random `sk_txhash`. That makes the transmit queue
# independent of the sending CPU, which silently voids any experiment that
# moves the senders between cores to see where transmit goes — the queue was
# never following the core in the first place.
#
# The mask is one hex word, correct only while the CPU index stays under 32.
xpson)
  IF=$1
  NC=$(nproc)
  [ "$NC" -gt 32 ] && { echo "!! $NC cpus exceeds the single-word mask this writes" >&2; exit 1; }
  n=0
  for q in $(txq "$IF"); do
    p=/sys/class/net/$IF/queues/tx-$q
    [ -w "$p/xps_cpus" ] || continue
    # Indexed by the queue's own NAME, never by glob order: `tx-*` sorts tx-0
    # tx-1 tx-10 ... tx-2, and a counter over that order mismaps half the
    # queues. That defect went unnoticed through a whole measured run once.
    printf '%x\n' $(( 1 << (q % NC) )) > "$p/xps_cpus" 2>/dev/null && n=$(( n + 1 ))
  done
  echo "xps set 1:1 on $n tx queues of $IF (queue k -> cpu k%$NC)"
  ;;

qsnap)
  TAG=$1; PH=$2; IF=$3
  V=$(vdev "$IF")
  # The CPU-column header is kept with the rows. The row format is
  # "<irq>: <one count per CPU> <chip> <name>", so the delta arithmetic needs to
  # know where the counts stop, and deriving that from `nproc` is wrong on any
  # host where the shell's affinity mask is narrower than the online set — the
  # sum would silently truncate while the shares still totalled 100%.
  { head -1 /proc/interrupts; grep -E "$V-(input|output)\." /proc/interrupts; } > "/tmp/probe-$TAG.irq$PH"
  ethtool -S "$IF" 2>/dev/null > "/tmp/probe-$TAG.eths$PH"
  date +%s.%N > "/tmp/probe-$TAG.t$PH"
  # Phase 0 opens a window, so drop any phase 1 left behind by a previous run:
  # otherwise a dropped ssh lets `qreport` pair this run's start with the last
  # run's end. That failure does not look like a failure, it looks like a number.
  [ "$PH" = 0 ] && rm -f "/tmp/probe-$TAG.irq1" "/tmp/probe-$TAG.eths1" "/tmp/probe-$TAG.t1"
  echo "qsnap $PH ok ($(wc -l < "/tmp/probe-$TAG.irq$PH") irq lines, $(wc -l < "/tmp/probe-$TAG.eths$PH") ethtool lines)"
  ;;

qreport)
  TAG=$1; IF=$2
  for p in 0 1; do
    for f in irq eths t; do
      [ -s "/tmp/probe-$TAG.$f$p" ] || { echo "missing /tmp/probe-$TAG.$f$p — refusing to report" >&2; exit 1; }
    done
  done
  EL=$(awk -v a="$(cat "/tmp/probe-$TAG.t0")" -v b="$(cat "/tmp/probe-$TAG.t1")" 'BEGIN { printf "%.2f", b - a }')
  echo "PROBEWINDOW ${EL}s"

  # Per-queue interrupt deltas. A /proc/interrupts row is
  #   "<irq>: <one count per CPU> <chip> <name>"
  # so the counts are fields 2..NCPU+1 and everything after that is text. NCPU
  # comes from nproc, not from NF, which would sweep the trailing chip name into
  # the sum.
  awk '
    # First line of each file is the CPU header: one field per online CPU.
    FNR == 1 { if (NR == 1) ncpu = NF; next }
    function key(  n, a) { n = split($0, a, " "); return a[n] }
    function total(  i, t) { t = 0; for (i = 2; i <= ncpu + 1; i++) t += $i + 0; return t }
    FNR == NR { p[key()] = total(); seen[key()] = 1; next }
    { k = key(); if (k in seen) print k, total() - p[k] }
  ' "/tmp/probe-$TAG.irq0" "/tmp/probe-$TAG.irq1" \
  | sort -t. -k2 -n \
  | awk '
      # input and output are totalled separately. Sharing one denominator would
      # dilute the receive share with transmit completions, and the receive
      # share is the entire question — a queue taking 88% of receive would print
      # as 44% next to an equal volume of TX interrupts.
      { d = ($1 ~ /-input\./) ? "in" : "out"; n[d, ++c[d]] = $1; v[d, c[d]] = $2; tot[d] += $2 }
      END {
        for (i = 1; i <= c["in"]; i++)
          printf "IRQD-RX %-26s %12d  %5.1f%%\n", n["in", i], v["in", i], (tot["in"] ? v["in", i] * 100 / tot["in"] : 0)
        for (i = 1; i <= c["out"]; i++)
          printf "IRQD-TX %-26s %12d  %5.1f%%\n", n["out", i], v["out", i], (tot["out"] ? v["out", i] * 100 / tot["out"] : 0)
        printf "IRQTOTAL rx=%d over %d queues, tx=%d over %d queues\n", tot["in"], c["in"], tot["out"], c["out"]
        # The headline discriminator, computed rather than eyeballed off the table.
        mx = 0; mn = -1; mnq = ""; mxq = ""
        for (i = 1; i <= c["in"]; i++) {
          if (v["in", i] > mx) { mx = v["in", i]; mxq = n["in", i] }
          if (mn < 0 || v["in", i] < mn) { mn = v["in", i]; mnq = n["in", i] }
        }
        printf "IRQSPREAD rx max=%d (%s) min=%d (%s) ratio=%s\n", mx, mxq, mn, mnq, (mn > 0 ? sprintf("%.2fx", mx / mn) : "inf")
      }'

  # Per-queue packet deltas. virtio_net has spelled these both `rx_queue_0_packets`
  # and `rx0_packets` across versions; match either rather than pinning one and
  # silently reporting an empty table on the other kernel.
  awk -F: '
    function norm(s) { gsub(/^[ \t]+|[ \t]+$/, "", s); return s }
    { k = norm($1); v = norm($2) + 0 }
    k !~ /^(rx|tx)[_a-z]*[0-9]+[_a-z]*_packets$/ { next }
    FNR == NR { p[k] = v; seen[k] = 1; next }
    { if (k in seen) printf "PKTD %-28s %12d\n", k, v - p[k] }
  ' "/tmp/probe-$TAG.eths0" "/tmp/probe-$TAG.eths1" \
  | sort -k2 -V
  ;;

*)
  echo "usage: nic-probe.sh <feat|state|driverdefault|xpsoff|xpson|qsnap|qreport> ..." >&2
  exit 2
  ;;
esac
