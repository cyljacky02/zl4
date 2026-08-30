#!/bin/bash
# The proxy half of the two-host NIC benchmark. Runs ON the proxy host; every
# subcommand is invoked over ssh by `bench/nic.sh`, which runs on the load host.
#
# Why a separate script rather than a pile of inline ssh commands: the quoting
# survives. Bash heredocs and PowerShell here-strings both mangle over ssh, so
# this is written once, copied with scp, and called with plain arguments.
#
# State between subcommands lives in /tmp/nic-<tag>.*, because each ssh call is
# a fresh shell and the proxy has to outlive the call that started it.
#
# Subcommands:
#   iface <vpc-ip>              print the interface that owns that address
#   info <iface>                RSS, IRQ and offload state, for the record
#   tune <iface> <W>            queue k's IRQ pair -> cpu k%W, XPS to match.
#                               Queue count only changes if NIC_QUEUES is set.
#   untune <iface>              undo `tune` as far as it can be undone
#   start <tag> <conf> <W>      start one zl4, masked to cores 0..W-1
#   startsplit <tag> <W> <conf-prefix>
#                               start W single-worker zl4s, each taskset to one core
#   snap <tag> <phase> <W>      sample CPU, per-thread and softirq counters
#   report <tag> <W>            print the deltas between phases 0 and 1
#   stop <tag>                  kill whatever `start`/`startsplit` left running
set -u

B=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$B/lib.sh"
# Everything the proxy half needs is deployed into one directory: this script,
# lib.sh for the sampling helpers, and the zl4 binary itself.
ZL4=${ZL4:-$B/zl4}

cmd=${1:-}
shift || true

# --- interface discovery ----------------------------------------------------
# The VPC address is the one that matters; the public interface is irrelevant
# to the measurement and must not be the one that gets tuned.
case "$cmd" in
iface)
  ip -o -4 addr show | awk -v want="$1" '$4 ~ "^"want"/" { print $2; found = 1; exit }
    END { if (!found) { print "no interface owns " want > "/dev/stderr"; exit 1 } }'
  ;;

# --- state worth recording next to any number this host produces -------------
info)
  IF=$1
  echo "kernel: $(uname -r)"
  echo "cores: $(nproc)"
  echo "iface: $IF"
  echo "--- ethtool -l ---"; ethtool -l "$IF" 2>&1 | sed 's/^/  /'
  echo "--- ethtool -x (indirection table) ---"; ethtool -x "$IF" 2>&1 | head -12 | sed 's/^/  /'
  echo "--- ethtool -k (offloads, abridged) ---"
  ethtool -k "$IF" 2>/dev/null | grep -E 'tcp-segmentation|generic-receive|large-receive|scatter-gather' | sed 's/^/  /'
  echo "--- irqs ---"; grep -E "$IF|virtio[0-9]+-(input|output)" /proc/interrupts | sed 's/^/  /'
  echo "--- irqbalance ---"
  if pgrep -x irqbalance >/dev/null; then echo "  RUNNING — will fight IRQ pinning"; else echo "  not running"; fi
  echo "--- rps ---"
  for q in /sys/class/net/"$IF"/queues/rx-*; do
    [ -e "$q/rps_cpus" ] && echo "  $(basename "$q") rps_cpus=$(cat "$q/rps_cpus")"
  done
  ;;

# --- NIC locality tuning -----------------------------------------------------
# ADR-0016 calls this the largest free win on real hardware and lists it as
# untested. It needs no zl4 change at all, which is exactly why it is the
# baseline that CBPF steering has to beat: steering is only worth code if it
# buys something on TOP of putting the interrupts in the right place.
#
# Three separate things, and they are not interchangeable:
#   ethtool -L   how many hardware receive queues exist
#   ethtool -X   which of them the RSS hash actually spreads across
#   smp_affinity which CPU takes each queue's interrupt
# Setting only the first leaves the indirection table spreading over queues
# whose interrupts still land wherever irqbalance last put them.
tune)
  IF=$1; W=$2
  # irqbalance moves IRQs back on its own timer, so pinning without stopping it
  # decays partway through a run and the result is a mix of two configurations.
  if pgrep -x irqbalance >/dev/null; then
    systemctl stop irqbalance 2>/dev/null || pkill -x irqbalance 2>/dev/null
    echo "stopped irqbalance"
  fi
  # Cutting the queue count is OPT-IN, and that is a change from what ADR-0016
  # suggested ("RSS queues equal to worker count"). Measured here at two
  # workers, `ethtool -L combined 2` on a 16-queue virtio NIC cost 45% of
  # throughput and doubled p99 while leaving the proxy at 35% CPU: fewer queues
  # means each NAPI poll drains more packets, which is 28x fewer NET_RX
  # softirqs and much better CPU efficiency, but more latency — and at a fixed
  # connection count throughput is concurrency over latency, so it reads as a
  # loss. Locality is what steering needs, and locality comes from where the
  # IRQs are pinned, not from how many queues exist. So the default keeps every
  # queue and pins them onto the worker cores.
  #
  # `ethtool -X` is not supported by this virtio-net at all ("Operation not
  # supported"), so the indirection table cannot be reshaped either way; the
  # queue count is the only RSS lever the driver offers.
  # Set unconditionally — to NIC_QUEUES when asked, otherwise back to the
  # hardware maximum. `tune` has to leave the NIC in the same state whatever it
  # was in before, and an earlier `NIC_QUEUES=1` run otherwise persists: it
  # cost a whole scaling sweep, which ran on a one-queue NIC, reported 8-45%
  # proxy CPU and no scaling at all, and looked like a result about zl4.
  QWANT=${NIC_QUEUES:-$(ethtool -l "$IF" 2>/dev/null | awk '/^Combined/ { print $2; exit }')}
  if [ -n "${QWANT:-}" ]; then
    ethtool -L "$IF" combined "$QWANT" 2>&1 | sed 's/^/  ethtool -L: /' || true
    ethtool -X "$IF" equal "$QWANT" 2>&1 | sed 's/^/  ethtool -X: /' || true
  fi

  # Queue pairs pinned to CPUs 0..W-1: queue k's interrupt goes to cpu k%W, and
  # BOTH halves of the pair go to the same core. That is the correspondence
  # `SO_ATTACH_REUSEPORT_CBPF` relies on, since its program returns the CPU that
  # took the interrupt.
  #
  # Both halves, because pinning only `-input` leaves transmit completion for
  # the same queue firing on whatever core the kernel picked, and on this driver
  # that accounted for 18% of receive softirqs still landing off the worker
  # cores while the run claimed to be tuned.
  #
  # Scoped to THIS interface's own PCI device, because the host has two virtio
  # NICs and a bare `virtio[0-9]+-input` match repins the public interface's
  # queues as well — silently, and with the enumeration index running across
  # both devices.
  VDEV=$(basename "$(readlink -f "/sys/class/net/$IF/device" 2>/dev/null)" 2>/dev/null)
  n=0
  if [ -n "${VDEV:-}" ]; then
    while read -r irq name; do
      [ -w "/proc/irq/$irq/smp_affinity_list" ] || continue
      # Queue index from the IRQ name, so input.3 and output.3 share a core.
      k=${name##*.}
      case "$k" in ''|*[!0-9]*) k=$n ;; esac
      echo $(( k % W )) > "/proc/irq/$irq/smp_affinity_list" 2>/dev/null \
        && { echo "  $name (irq $irq) -> cpu $(( k % W ))"; n=$(( n + 1 )); }
    done < <(awk -F: -v d="$VDEV" '
      $0 ~ d "-(input|output)\\." { gsub(/ /, "", $1); print $1, $NF }' /proc/interrupts)
  fi
  [ "$n" = 0 ] && echo "  !! no queue IRQs matched for $IF: steering has nothing to be affine to" >&2

  # Transmit side: let each CPU use its own queue, so the reply leaves on the
  # core that produced it and does not bounce a completion to another core.
  #
  # The mask is written as a single hex word, which is only correct while the
  # bit index stays under 32; past that the kernel wants comma-separated 32-bit
  # groups and a bare word would silently set the wrong CPUs. No host this
  # benchmark runs on is near that, so it is a guard rather than a code path.
  # The CPU comes from the queue's own NAME, not from a counter over the glob.
  # `tx-*` sorts lexically — tx-0 tx-1 tx-10 tx-11 … tx-15 tx-2 tx-3 … — so a
  # counter assigns tx-2 the ninth slot. On the 16-queue NIC this benchmark ran
  # on, that mismapped eight of the sixteen transmit queues onto a CPU other
  # than the one their own completion IRQ was pinned to, breaking the queue-pair
  # invariant the IRQ loop above exists to establish. Silently: the run still
  # reported itself tuned.
  if [ "$W" -gt 32 ]; then
    echo "  !! W=$W exceeds the single-word xps_cpus mask this writes; skipping XPS" >&2
  else
    for tx in /sys/class/net/"$IF"/queues/tx-*; do
      [ -w "$tx/xps_cpus" ] || continue
      q=$(basename "$tx"); q=${q#tx-}
      case "$q" in ''|*[!0-9]*) continue ;; esac
      printf '%x\n' $(( 1 << (q % W) )) > "$tx/xps_cpus" 2>/dev/null
    done
  fi

  # RPS is software steering: it would redistribute packets in the kernel and
  # hide whatever the hardware did, which is the thing being measured.
  for rq in /sys/class/net/"$IF"/queues/rx-*; do
    [ -w "$rq/rps_cpus" ] && echo 0 > "$rq/rps_cpus" 2>/dev/null
  done
  echo "tuned $IF: $W queues, $n rx irqs pinned, xps set, rps off"
  ;;

# Undo `tune`. This has to put the IRQ affinities back as well as the queue
# count, and that is not a detail: `bench/nic-rounds.sh` rotates the case order,
# so `baseline` runs after `affinity` in three rounds out of four. An untune
# that restored only the queue count would leave every receive IRQ still pinned
# to cores 0..W-1, and those three rounds would measure a tuned box under the
# name `baseline` — the comparison the whole script exists for, quietly
# reporting that tuning is worth nothing.
#
# irqbalance stays stopped on purpose. Restarting it would have it drift the
# affinities during the run, so `baseline` here means "IRQs spread across every
# CPU, as the kernel leaves them", not "whatever irqbalance decides minute to
# minute" — a reproducible baseline rather than a realistic one, and the `info`
# output records whether irqbalance was running before any of this started.
untune)
  IF=$1
  MAXQ=$(ethtool -l "$IF" 2>/dev/null | awk '/^Combined/ { print $2; exit }')
  [ -n "${MAXQ:-}" ] && ethtool -L "$IF" combined "$MAXQ" 2>/dev/null
  [ -n "${MAXQ:-}" ] && ethtool -X "$IF" equal "$MAXQ" 2>/dev/null
  ALL="0-$(( $(nproc) - 1 ))"
  VDEV=$(basename "$(readlink -f "/sys/class/net/$IF/device" 2>/dev/null)" 2>/dev/null)
  n=0
  if [ -n "${VDEV:-}" ]; then
    while read -r irq name; do
      [ -w "/proc/irq/$irq/smp_affinity_list" ] || continue
      echo "$ALL" > "/proc/irq/$irq/smp_affinity_list" 2>/dev/null && n=$(( n + 1 ))
    done < <(awk -F: -v d="$VDEV" '
      $0 ~ d "-(input|output)\\." { gsub(/ /, "", $1); print $1, $NF }' /proc/interrupts)
  fi
  # XPS OFF. Not "back to the default" — this is strictly less than the state
  # the box boots in, and the difference is not small.
  #
  # Measured 2026-08-30: a fresh boot of this instance has the driver's own 1:1
  # map already installed (tx-k -> cpu k, read straight out of sysfs before
  # anything touched the NIC). The `ethtool -L` above does NOT put it back after
  # this loop clears it, because the channel count it sets is the count the
  # interface already has, and an unchanged count does not re-run
  # virtnet_set_affinity. Verified directly: clear XPS by hand, `ethtool -L
  # combined 16` on an interface already at 16 leaves it cleared; `combined 8`
  # then `combined 16` brings the 1:1 map straight back.
  #
  # So `baseline` is "XPS off", and no operator's machine is in that state.
  # Left as it is on purpose — every number recorded before 2026-08-30 is
  # against this case, and changing it would silently make them incomparable.
  # The honest comparison lives in the `stock` case instead, which restores the
  # driver default via nic-probe.sh and is what bench/nic-rounds.sh now quotes
  # as the value of tuning.
  for tx in /sys/class/net/"$IF"/queues/tx-*; do
    [ -w "$tx/xps_cpus" ] && echo 0 > "$tx/xps_cpus" 2>/dev/null
  done
  echo "untuned $IF: combined=${MAXQ:-unknown}, $n rx irqs back to $ALL, xps OFF (not the driver default)"
  ;;

# --- running the proxy -------------------------------------------------------
# Masked to cores 0..W-1, matching what `startsplit` gets from its per-process
# `taskset`. zl4's `affinity on` pins each worker to cpu i, but its main, stats
# and health threads would otherwise float across every idle core — so the
# grouped case would be running on W cores plus change against the split case's
# W. On loopback that difference alone reversed the verdict at eight workers.
#
# `startmask` is the same thing with the mask given literally, for experiments
# that need to vary the core mask independently of the worker count — putting
# eight workers on one core, say, which is the D1 discriminator in
# docs/research/2026-08-30-virtio-net-receive-steering-without-rss.md. `start`
# is `startmask` with the mask the worker count implies, and is kept as its own
# name because every existing caller passes W.
start)
  TAG=$1; CONF=$2; W=$3
  set -- "$TAG" "$CONF" "0-$(( W - 1 ))"
  ;&
startmask)
  TAG=$1; CONF=$2; MASK=$3
  taskset -c "$MASK" "$ZL4" -c "$CONF" > "/tmp/nic-$TAG.log" 2>&1 &
  echo $! > "/tmp/nic-$TAG.pids"
  sleep 2
  P=$(cat "/tmp/nic-$TAG.pids")
  kill -0 "$P" 2>/dev/null || { echo "zl4 failed to start:" >&2; cat "/tmp/nic-$TAG.log" >&2; exit 1; }
  echo "started pid $P"
  ;;

# The `ports` case: W separate single-worker processes, no reuseport group.
# Each is taskset to one core because a single-worker zl4 with `affinity on`
# would pin its one worker to cpu 0 — every process to the same core.
#
# taskset pins the WHOLE process, so each proxy's main, stats and health threads
# land on that same core. That is deliberate and it is what the grouped case
# must be matched against: on loopback, leaving the grouped case unmasked gave
# it W cores plus change against the split case's W, and at eight workers that
# alone reversed the verdict. `start` above is masked to 0..W-1 by its caller
# for the same reason.
startsplit)
  TAG=$1; W=$2; PRE=$3
  : > "/tmp/nic-$TAG.pids"
  for i in $(seq 0 $(( W - 1 ))); do
    taskset -c "$i" "$ZL4" -c "${PRE}-$i.conf" > "/tmp/nic-$TAG-$i.log" 2>&1 &
    echo $! >> "/tmp/nic-$TAG.pids"
  done
  sleep 2
  while read -r P; do
    kill -0 "$P" 2>/dev/null || { echo "a split zl4 failed to start:" >&2; cat "/tmp/nic-$TAG"-*.log >&2; exit 1; }
  done < "/tmp/nic-$TAG.pids"
  echo "started $(wc -l < "/tmp/nic-$TAG.pids") pids"
  ;;

# --- sampling ----------------------------------------------------------------
# Each snapshot records the proxy host's own monotonic clock. The load runs on
# the other host, so the sampling window is bracketed by two ssh round-trips and
# is NOT exactly SECS long; `report` divides by the elapsed time recorded here
# rather than by the requested SECS, which removes the round-trip from the
# denominator instead of leaving a couple of percent of skew in every CPU
# figure.
snap)
  TAG=$1; PH=$2; W=$3
  PIDS=$(tr '\n' ' ' < "/tmp/nic-$TAG.pids")
  # Busy jiffies on the worker cores and on every other core. The proxy is
  # masked to 0..W-1, but softirq is not: it runs wherever the interrupt landed.
  # Untuned, receive processing spreads over all cores and half of it happens
  # on cores the proxy cannot use — free capacity that `tune` then moves onto
  # the worker cores. Without this pair, `baseline -> affinity` silently
  # compares two different CPU budgets and reads as a verdict on tuning.
  { cpu_busy 0 "$W"; cpu_busy "$W" $(( $(nproc) - W )); } > "/tmp/nic-$TAG.host$PH"
  # Opening a new window drops the old closing one, so a later `report` cannot
  # pair this run's phase 0 with a stale phase 1 left behind by a dropped ssh.
  # It would not look like a failure: it would look like a CPU figure.
  [ "$PH" = 0 ] && rm -f "/tmp/nic-$TAG".t1 "/tmp/nic-$TAG".cpu1 "/tmp/nic-$TAG".thr1 "/tmp/nic-$TAG".rx1 "/tmp/nic-$TAG".host1
  date +%s.%N > "/tmp/nic-$TAG.t$PH"
  # Whole-process user+system jiffies, summed over every proxy process.
  for P in $PIDS; do
    [ -r "/proc/$P/stat" ] && awk '{print $14 + $15}' "/proc/$P/stat"
  done | awk '{ s += $1 } END { print s + 0 }' > "/tmp/nic-$TAG.cpu$PH"
  thread_snapshot $PIDS > "/tmp/nic-$TAG.thr$PH"
  # NET_RX softirqs per CPU: the direct evidence for where the NIC's receive
  # work actually landed, which is the whole question a loopback run cannot ask.
  awk '/^ *NET_RX:/ { for (i = 2; i <= NF; i++) printf "%s ", $i; print "" }' /proc/softirqs \
    > "/tmp/nic-$TAG.rx$PH"
  echo "snap $PH ok"
  ;;

report)
  TAG=$1; W=$2
  T0=$(cat "/tmp/nic-$TAG.t0"); T1=$(cat "/tmp/nic-$TAG.t1")
  C0=$(cat "/tmp/nic-$TAG.cpu0"); C1=$(cat "/tmp/nic-$TAG.cpu1")
  EL=$(awk -v a="$T0" -v b="$T1" 'BEGIN { printf "%.2f", b - a }')
  USED=$(( C1 - C0 ))
  # Ceiling is W cores fully busy for the sampled window, in jiffies.
  echo "PROXYCPU $(awk -v u="$USED" -v w="$W" -v e="$EL" \
    'BEGIN { printf "%d %.0f %.0f", u, w * e * 100, (w * e * 100 ? u * 100 / (w * e * 100) : 0) }') $EL"
  echo "PROXYSPREAD $(thread_spread "/tmp/nic-$TAG.thr0" "/tmp/nic-$TAG.thr1" "$W")"
  # Whole-host busy time, split at the worker-core boundary. Compare it across
  # cases before reading any throughput gap: if `affinity` won while also
  # consuming more of the cores the proxy is masked to, it won despite a
  # smaller budget, and if it lost, the budget is the first thing to suspect.
  paste -d' ' "/tmp/nic-$TAG.host0" "/tmp/nic-$TAG.host1" | awk -v e="$EL" '
    NR == 1 { won = $2 - $1 } NR == 2 { off = $2 - $1 }
    END { printf "PROXYHOST worker_cores=%d other_cores=%d jiffies over %ss\n", won, off, e }'
  # Per-CPU NET_RX deltas, and how concentrated they are on cores 0..W-1.
  # A run where receive softirqs land off the worker cores is a run where
  # steering cannot help, and that has to be visible rather than inferred.
  paste -d' ' "/tmp/nic-$TAG.rx0" "/tmp/nic-$TAG.rx1" | awk -v w="$W" '
    {
      n = NF / 2
      for (i = 1; i <= n; i++) {
        d = $(n + i) - $i
        tot += d
        if (i <= w) on += d
        if (d > 0) printf "  rx cpu%d %d\n", i - 1, d
      }
      printf "PROXYRX total=%d on_worker_cores=%.1f%%\n", tot, (tot ? on * 100 / tot : 0)
    }'
  ;;

stop)
  TAG=$1
  [ -r "/tmp/nic-$TAG.pids" ] && while read -r P; do kill "$P" 2>/dev/null; done < "/tmp/nic-$TAG.pids"
  sleep 1
  pkill -x zl4 2>/dev/null
  echo "stopped"
  ;;

*)
  echo "usage: nic-proxy.sh <iface|info|tune|untune|start|startsplit|snap|report|stop> ..." >&2
  exit 2
  ;;
esac
