#!/bin/bash
# Runs ON the proxy host, alongside nic-proxy.sh. Answers the receive-steering
# questions nic-proxy.sh cannot: it samples NET_RX softirqs per CPU, and the
# open question is per QUEUE. Those are different observables — the harness pins
# two queues onto each worker core, so a per-CPU histogram sums the pair and can
# hide a wildly uneven per-queue one. That is exactly what it did in the
# 2026-08-30 logs, where "cores 8-15 take zero" read as "queues 8-15 are idle"
# and the IRQ dump showed all sixteen carrying millions.
#
# Everything here is read-only except `driverdefault` and `xpsoff`, which are
# named for what they write.
#
# Snapshots keep the RAW text of /proc/interrupts and `ethtool -S` rather than a
# parsed summary, because the parse is the part most likely to be wrong and the
# raw bytes are what a later re-reading needs.
#
# Subcommands:
#   feat                        virtio feature bitmap + whether RSS is negotiated
#   state <iface>               XPS map, IRQ affinity wanted vs effective, RPS
#   driverdefault <iface>       ethtool -L combined MAX and NOTHING else, so the
#                               driver's own virtnet_set_affinity map is what
#                               gets observed. This is NOT what nic-proxy.sh's
#                               `untune` leaves behind: that calls the same
#                               ethtool and then overwrites the affinities and
#                               clears XPS, so `baseline` runs with XPS OFF, not
#                               with XPS at the driver default.
#   xpsoff <iface>              clear every tx queue's xps_cpus
#   qsnap <tag> <phase> <iface> raw per-queue counters
#   qreport <tag> <iface>       deltas between phase 0 and phase 1
set -u

cmd=${1:-}
shift || true

# The interface's own PCI device, so a two-NIC host does not get the public
# interface's queues counted into this one's. nic-proxy.sh scopes its IRQ writes
# the same way and for the same reason.
vdev() { basename "$(readlink -f "/sys/class/net/$1/device" 2>/dev/null)" 2>/dev/null; }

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
  for q in $(ls -d /sys/class/net/"$IF"/queues/tx-* 2>/dev/null | sed 's/.*tx-//' | sort -n); do
    p=/sys/class/net/$IF/queues/tx-$q
    echo "  tx-$q xps_cpus=$(cat "$p/xps_cpus" 2>/dev/null) xps_rxqs=$(cat "$p/xps_rxqs" 2>/dev/null)"
  done
  echo "--- rps ---"
  for q in $(ls -d /sys/class/net/"$IF"/queues/rx-* 2>/dev/null | sed 's/.*rx-//' | sort -n); do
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
  # 16` brought the 1:1 map straight back. So the count is bounced through
  # MAXQ-1 to force the reinstall.
  #
  # This is not a detail. `nic-proxy.sh untune` calls `ethtool -L combined
  # $MAXQ` on an interface already at $MAXQ and then clears XPS by hand, so its
  # ethtool call reinstalls nothing and the clear is permanent for the rest of
  # the boot. `baseline` therefore runs with XPS OFF, not at the driver default,
  # and an earlier version of THIS subcommand had the same bug — it reported
  # "driver default restored" over four measured runs that were all XPS-off.
  IF=$1
  MAXQ=$(ethtool -l "$IF" 2>/dev/null | awk '/^Combined/ { print $2; exit }')
  if [ -n "${MAXQ:-}" ] && [ "$MAXQ" -gt 1 ]; then
    ethtool -L "$IF" combined $(( MAXQ - 1 )) 2>&1 | sed 's/^/  /'
    ethtool -L "$IF" combined "$MAXQ" 2>&1 | sed 's/^/  /'
  else
    echo "  !! combined=${MAXQ:-unknown}: cannot bounce the channel count, XPS not reinstalled" >&2
  fi
  echo "driver default restored on $IF (combined=${MAXQ:-unknown}): IRQ affinity and XPS are now the driver's own"
  echo -n "  xps now: "
  for q in $(ls -d /sys/class/net/"$IF"/queues/tx-* 2>/dev/null | sed 's/.*tx-//' | sort -n); do
    printf 'tx-%s=%s ' "$q" "$(cat /sys/class/net/"$IF"/queues/tx-"$q"/xps_cpus 2>/dev/null)"
  done
  echo
  ;;

xpsoff)
  IF=$1
  n=0
  for q in /sys/class/net/"$IF"/queues/tx-*; do
    [ -w "$q/xps_cpus" ] && echo 0 > "$q/xps_cpus" 2>/dev/null && n=$(( n + 1 ))
  done
  echo "xps cleared on $n tx queues of $IF"
  ;;

# Install a 1:1 CPU-to-queue XPS map explicitly. Needed because the driver's own
# map is NOT what a fresh interface carries here — measured 2026-08-30: every
# tx-*/xps_cpus reads 0000 on this host both at boot and after `ethtool -L`.
#
# Without this, transmit-queue selection falls through to `skb_tx_hash`, which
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
  for q in $(ls -d /sys/class/net/"$IF"/queues/tx-* 2>/dev/null | sed 's/.*tx-//' | sort -n); do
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
  grep -E "$V-(input|output)\." /proc/interrupts > "/tmp/probe-$TAG.irq$PH"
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
  NCPU=$(nproc) awk '
    BEGIN { ncpu = ENVIRON["NCPU"] + 0 }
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
  echo "usage: nic-probe.sh <feat|state|driverdefault|xpsoff|qsnap|qreport> ..." >&2
  exit 2
  ;;
esac
