#!/bin/bash
# The proxy half of the two-host NIC benchmark. Runs ON the proxy host; every
# subcommand is invoked over ssh by `bench/nic.sh`, which runs on the load host.
#
# Why a separate script rather than a pile of inline ssh commands: the quoting
# survives. Bash heredocs and PowerShell here-strings both mangle over ssh, so
# this is written once, copied with scp, and called with plain arguments.
#
# State between subcommands lives in /tmp/nic-<tag>.*, because each ssh call is
# a fresh shell and the proxy has to outlive the call that started it. What a
# run leaves behind is evidence: every start moves the previous run's log to
# /tmp/log-archive/ and `sssample` moves the previous run's samples to
# /tmp/ss-archive/, and both directories are fetched before teardown.
#
# Subcommands:
#   iface <vpc-ip>              print the interface that owns that address
#   info <iface>                RSS, IRQ and offload state, for the record
#   tune <iface> <W>            queue k's IRQ pair -> cpu k%W, XPS to match.
#                               Queue count only changes if NIC_QUEUES is set.
#   untune <iface>              undo `tune` as far as it can be undone
#   swreset <iface>             RPS, RFS and IRQ deferral all off (the boot state)
#   rps <iface> <hexmask>       RPS: rps_cpus on every receive queue
#   rfs <iface> <sock> <flow>   RFS: rps_sock_flow_entries and per-queue rps_flow_cnt
#   defer <iface> <irqs> <us>   napi_defer_hard_irqs and gro_flush_timeout
#   start <tag> <conf> <W> [bin]
#                               start one zl4, masked to cores 0..W-1; `bin`
#                               selects an experimental build (issue #65)
#   startsplit <tag> <W> <conf-prefix>
#                               start W single-worker zl4s, each taskset to one core
#   startproc <tag> <W> <cmd...>
#                               start any other contender masked to cores 0..W-1,
#                               collecting its forked children into the pid file
#   snap <tag> <phase> <W>      sample CPU, per-thread and softirq counters
#   report <tag> <W>            print the deltas between phases 0 and 1
#   tcpsnap <tag> <phase>       snapshot the host-global TCP counters (lib.sh)
#   tcpdelta <tag>              print their deltas between phases 0 and 1
#   sssample <tag> <n> <secs>   n `ss -tin` samples of the relay sockets, one
#                               every <secs>, in the background (bounded)
#   sssummary <tag>             one line per sample: retransmits, RTO state
#   ops <stats-port>            zl4's own counters, the ones the rental
#                               programs read per run, on one line
#   stop <tag>                  kill whatever `start`/`startsplit` left running
set -u

B=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$B/lib.sh"
# Everything the proxy half needs is deployed into one directory: this script,
# lib.sh for the sampling helpers, and the zl4 binary itself.
ZL4=${ZL4:-$B/zl4}

# The previous run's log moves aside rather than being overwritten, the way
# `sssample` keeps its raw samples (issue #63): on the 2026-09-04 rental two
# bulk rows were dropped on generator-side errors, and by the time they were
# read the proxy's own account of them — a close reason, an io_errors line —
# was gone under the next contender's log. Named by the log's last-write
# time — the run's end for a contender that logs at shutdown, its start for
# one that logs only at startup — so the archive lists the runs in the order
# the rounds ran them, dropped runs included; threeway.sh's `started` line
# per run is the clock to match a row against. The live path stays where
# threeway.sh greps the proof-of-application lines and nic.sh its busy-poll
# line.
archive_log() { # <log>...
  local f base dst
  mkdir -p /tmp/log-archive
  for f in "$@"; do
    [ -e "$f" ] || continue
    base=${f##*/}; base=${base#nic-}; base=${base%.log}
    dst="/tmp/log-archive/$base-$(date -r "$f" +%s).log"
    while [ -e "$dst" ]; do dst="${dst%.log}x.log"; done
    mv "$f" "$dst"
  done
}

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
  # Issue #59's two environment facts: whether the copy path's fresh page
  # frags are zeroed at allocation (the profile's clear_page share is only
  # there to remove if they are), and whether zl4 — started by this same
  # script over the same kind of ssh session, so with these limits and this
  # uid — is charged RLIMIT_MEMLOCK for its zero-copy pins (only without
  # CAP_IPC_LOCK; uid 0 in the init namespace has it).
  echo "--- init_on_alloc / memlock ---"
  echo "  cmdline: $(grep -o 'init_on_alloc=[0-9]' /proc/cmdline || echo 'init_on_alloc unset')  config: $(grep -E '^(# )?CONFIG_INIT_ON_ALLOC_DEFAULT_ON' "/boot/config-$(uname -r)" 2>/dev/null || echo 'CONFIG_INIT_ON_ALLOC_DEFAULT_ON not found')"
  # CAP_IPC_LOCK is bit 14 of CapEff; a process holding it is never charged.
  CAPEFF=$(awk '/^CapEff:/ { print $2 }' /proc/self/status)
  echo "  memlock soft=$(ulimit -S -l) hard=$(ulimit -H -l) (KiB, or unlimited)  uid=$(id -u)  cap_ipc_lock=$(( (0x${CAPEFF:-0} >> 14) & 1 ))"
  echo "--- irqs ---"; grep -E "$IF|virtio[0-9]+-(input|output)" /proc/interrupts | sed 's/^/  /'
  echo "--- irqbalance ---"
  if pgrep -x irqbalance >/dev/null; then echo "  RUNNING — will fight IRQ pinning"; else echo "  not running"; fi
  echo "--- rps ---"
  for q in /sys/class/net/"$IF"/queues/rx-*; do
    [ -e "$q/rps_cpus" ] && echo "  $(basename "$q") rps_cpus=$(cat "$q/rps_cpus")"
  done
  # The rest of the software-steering state, so a run's log says what every
  # case started from. All zero at boot on this kernel; `swreset` puts them back.
  echo "--- rfs / irq deferral ---"
  echo "  rps_sock_flow_entries=$(sysctl -n net.core.rps_sock_flow_entries 2>/dev/null)"
  echo "  rps_flow_cnt (distinct values over rx queues): $(cat /sys/class/net/"$IF"/queues/rx-*/rps_flow_cnt 2>/dev/null | sort -u | tr '\n' ' ')"
  echo "  napi_defer_hard_irqs=$(cat /sys/class/net/"$IF"/napi_defer_hard_irqs 2>/dev/null) gro_flush_timeout=$(cat /sys/class/net/"$IF"/gro_flush_timeout 2>/dev/null)"
  ;;

# --- NIC locality tuning -----------------------------------------------------
# ADR-0016 called this the largest free win on real hardware and listed it as
# untested. Measured since, on three rentals, it is not: a stock virtio-net
# already has each worker's interrupts on that worker's core, and this
# recipe's two queues per core costs about 30% per core against that (see the
# queue-count note below). It needs no zl4 change at all, which is still why it
# is the baseline that CBPF steering has to beat: steering is only worth code
# if it buys something on TOP of putting the interrupts in the right place.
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
  # Measured again 2026-08-30 (third rental) at eight workers: the default —
  # sixteen queues, two per worker core — is what costs 31% of per-core
  # efficiency against one queue per core, because each queue then batches
  # 2.4 packets per interrupt instead of 6.8. `NIC_QUEUES=W` (the `q8` case in
  # nic.sh) measures the same as `stock`. The default is still every queue,
  # because `affinity` is the case every earlier number was recorded against;
  # it is no longer the configuration to recommend.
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
  QNOW=""
  if [ -n "${QWANT:-}" ]; then
    ethtool -L "$IF" combined "$QWANT" 2>&1 | sed 's/^/  ethtool -L: /'
    ethtool -X "$IF" equal "$QWANT" 2>&1 | sed 's/^/  ethtool -X: /' || true
    # Assert the count rather than trust the call. `ethtool -L` failing here
    # leaves the previous case's count in place, and a `q8` run at sixteen
    # queues is an `affinity` run reported under q8's name — the review of the
    # third rental found this path unchecked. `-X` is allowed to fail: this
    # virtio-net has no indirection table to reshape.
    QNOW=$(ethtool -l "$IF" 2>/dev/null | awk '/^Current hardware settings:/ { cur = 1 } cur && /^Combined:/ { print $2; exit }')
    if [ "${QNOW:-}" != "$QWANT" ]; then
      echo "!! $IF: wanted combined=$QWANT, have ${QNOW:-unknown}: not tuned, do not read this run" >&2
      exit 1
    fi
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
  # The count printed is the one the interface HOLDS, not the worker count:
  # a log line saying "8 queues" over a sixteen-queue NIC was how a wrong
  # count would have stayed invisible.
  echo "tuned $IF: combined=${QNOW:-unchanged}, $n rx irqs pinned onto cpus 0..$(( W - 1 )), xps set, rps off"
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

# --- software steering: RPS, RFS, deferred IRQs -----------------------------
# The knobs the tuning guides add on top of queue placement, each as its own
# case in bench/nic.sh so that what it costs on this device is measured rather
# than assumed. All three are OFF at boot on this kernel — rps_cpus=0, no flow
# tables, napi_defer_hard_irqs=0, gro_flush_timeout=0, recorded by `info` — so
# `stock` means "all of these off", and every case starts from `swreset`.
#
# Each of these exits non-zero if it wrote nothing, because a case whose setup
# silently failed is a `stock` run reported under another name.
swreset)
  IF=$1
  n=0
  for rq in /sys/class/net/"$IF"/queues/rx-*; do
    [ -w "$rq/rps_cpus" ] && echo 0 > "$rq/rps_cpus" 2>/dev/null && n=$(( n + 1 ))
    [ -w "$rq/rps_flow_cnt" ] && echo 0 > "$rq/rps_flow_cnt" 2>/dev/null
  done
  sysctl -q -w net.core.rps_sock_flow_entries=0 2>/dev/null
  echo 0 > /sys/class/net/"$IF"/napi_defer_hard_irqs 2>/dev/null
  echo 0 > /sys/class/net/"$IF"/gro_flush_timeout 2>/dev/null
  [ "$n" -gt 0 ] || { echo "!! swreset: no rx queue of $IF was writable" >&2; exit 1; }
  echo "swreset $IF: rps off on $n rx queues, rfs off, irq deferral off"
  ;;

# RPS: protocol processing for each packet moves to a CPU in the mask chosen by
# flow hash (get_rps_cpu, net/core/dev.c). On this device the hash is computed
# in software per packet — nothing negotiated HASH_REPORT — and a packet bound
# for another CPU goes through that CPU's backlog queue and an IPI. Which CPUs
# is the caller's choice; nic.sh passes the worker cores, so the CPU budget
# stays equal to `stock` and only the choice of core moves.
rps)
  IF=$1; MASK=$2
  n=0
  for rq in /sys/class/net/"$IF"/queues/rx-*; do
    [ -w "$rq/rps_cpus" ] && echo "$MASK" > "$rq/rps_cpus" 2>/dev/null && n=$(( n + 1 ))
  done
  [ "$n" -gt 0 ] || { echo "!! rps: could not write rps_cpus=$MASK on any rx queue of $IF" >&2; exit 1; }
  echo "rps on $IF: rps_cpus=$(cat /sys/class/net/"$IF"/queues/rx-0/rps_cpus) on $n rx queues"
  ;;

# RFS: the global socket flow table records the CPU that last called recvmsg
# on each socket, and get_rps_cpu steers the socket's packets there through
# the same backlog path. No RPS mask here — RFS does not need one; the `rfs`
# case leaves it off to stay one knob from `stock`, and `rpsrfs` sets it with
# the `rps` subcommand first.
rfs)
  IF=$1; SOCK=$2; FLOW=$3
  sysctl -q -w net.core.rps_sock_flow_entries="$SOCK" || { echo "!! rfs: sysctl rps_sock_flow_entries=$SOCK failed" >&2; exit 1; }
  n=0
  for rq in /sys/class/net/"$IF"/queues/rx-*; do
    [ -w "$rq/rps_flow_cnt" ] && echo "$FLOW" > "$rq/rps_flow_cnt" 2>/dev/null && n=$(( n + 1 ))
  done
  [ "$n" -gt 0 ] || { echo "!! rfs: could not write rps_flow_cnt=$FLOW on any rx queue of $IF" >&2; exit 1; }
  echo "rfs on $IF: rps_sock_flow_entries=$(sysctl -n net.core.rps_sock_flow_entries), rps_flow_cnt=$(cat /sys/class/net/"$IF"/queues/rx-0/rps_flow_cnt) on $n rx queues"
  ;;

# Software interrupt coalescing. After a poll that found work, NAPI leaves the
# interrupt masked and re-polls from an hrtimer every <us> microseconds until
# <irqs> consecutive polls find nothing (napi_complete_done, net/core/dev.c).
# It is the one batching knob that exists for a device with no coalescing of
# its own, and it costs up to <us> of latency per packet to get it.
defer)
  IF=$1; IRQS=$2; US=$3
  echo "$IRQS" > /sys/class/net/"$IF"/napi_defer_hard_irqs 2>/dev/null \
    && echo $(( US * 1000 )) > /sys/class/net/"$IF"/gro_flush_timeout 2>/dev/null \
    || { echo "!! defer: could not write napi_defer_hard_irqs/gro_flush_timeout on $IF" >&2; exit 1; }
  echo "defer on $IF: napi_defer_hard_irqs=$(cat /sys/class/net/"$IF"/napi_defer_hard_irqs) gro_flush_timeout=$(cat /sys/class/net/"$IF"/gro_flush_timeout)ns"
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
  TAG=$1; CONF=$2; W=$3; BIN=${4:-$ZL4}
  set -- "$TAG" "$CONF" "0-$(( W - 1 ))" "$BIN"
  ;&
startmask)
  TAG=$1; CONF=$2; MASK=$3; BIN=${4:-$ZL4}
  archive_log "/tmp/nic-$TAG.log"
  taskset -c "$MASK" "$BIN" -c "$CONF" > "/tmp/nic-$TAG.log" 2>&1 &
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
  archive_log "/tmp/nic-$TAG"-[0-9]*.log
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

# A contender that is not zl4, under the same mask and the same accounting.
# `snap`/`report` read /tmp/nic-<tag>.pids and do not care what the pids are,
# so the three-way comparison reuses the whole sampling path unchanged — the
# only thing this adds is starting an arbitrary command and collecting the
# processes it forked. One level of children is enough for every contender
# used so far: nginx forks its workers directly from the master, haproxy and
# zl4 stay single-process (threads are inside the pid). Collected AFTER the
# settle sleep, because nginx forks workers during startup and a list taken
# too early would leave the workers out of the CPU accounting — the per-core
# efficiency figure would then divide by the master's near-zero jiffies and
# report a contender several times cheaper than it is.
startproc)
  TAG=$1; W=$2; shift 2
  archive_log "/tmp/nic-$TAG.log"
  taskset -c "0-$(( W - 1 ))" "$@" > "/tmp/nic-$TAG.log" 2>&1 &
  echo $! > "/tmp/nic-$TAG.pids"
  sleep 2
  P=$(cat "/tmp/nic-$TAG.pids")
  kill -0 "$P" 2>/dev/null || { echo "$1 failed to start:" >&2; cat "/tmp/nic-$TAG.log" >&2; exit 1; }
  pgrep -P "$P" >> "/tmp/nic-$TAG.pids" 2>/dev/null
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
  TAG=$1; PH=$2; W=$3; IF=${4:-}
  PIDS=$(tr '\n' ' ' < "/tmp/nic-$TAG.pids")
  # Packets and receive interrupts over the window, when the caller names the
  # interface. NET_RX softirq counts alone cannot separate "fewer polls per
  # packet" from "fewer packets" — a configuration that coalesces ACKs moves
  # both — and interrupts are the poll count that softirq invocations only
  # approximate. Both are cheap to read and the ratio between them is the
  # batching claim in one number.
  if [ -n "$IF" ]; then
    rm -f "/tmp/nic-$TAG.pkt$PH" "/tmp/nic-$TAG.irq$PH"
    if [ -r "/sys/class/net/$IF/statistics/rx_packets" ]; then
      echo "$(cat "/sys/class/net/$IF/statistics/rx_packets") $(cat "/sys/class/net/$IF/statistics/tx_packets")" > "/tmp/nic-$TAG.pkt$PH"
    fi
    VDEV=$(basename "$(readlink -f "/sys/class/net/$IF/device" 2>/dev/null)" 2>/dev/null)
    if [ -n "${VDEV:-}" ]; then
      # Sum of every CPU column of every `<vdev>-input.N` row: the counts are
      # fields 2..NCPU+1 and the trailing fields are text, so the CPU count
      # comes from the header line rather than from NF.
      awk -v d="$VDEV" 'NR == 1 { ncpu = NF; next }
        $0 ~ d "-input\\." { for (i = 2; i <= ncpu + 1; i++) s += $i }
        END { print s + 0 }' /proc/interrupts > "/tmp/nic-$TAG.irq$PH"
    fi
  fi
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
  [ "$PH" = 0 ] && rm -f "/tmp/nic-$TAG".t1 "/tmp/nic-$TAG".cpu1 "/tmp/nic-$TAG".thr1 "/tmp/nic-$TAG".rx1 "/tmp/nic-$TAG".host1 "/tmp/nic-$TAG".pkt1 "/tmp/nic-$TAG".irq1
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
  # Packets and receive interrupts over the same window, if `snap` was given
  # the interface. Printed only when both phases have them: a missing side is
  # missing evidence, not a zero.
  if [ -s "/tmp/nic-$TAG.pkt0" ] && [ -s "/tmp/nic-$TAG.pkt1" ]; then
    paste -d' ' "/tmp/nic-$TAG.pkt0" "/tmp/nic-$TAG.pkt1" \
      | awk '{ printf "PROXYPKT rx=%d tx=%d\n", $3 - $1, $4 - $2 }'
  fi
  if [ -s "/tmp/nic-$TAG.irq0" ] && [ -s "/tmp/nic-$TAG.irq1" ]; then
    paste -d' ' "/tmp/nic-$TAG.irq0" "/tmp/nic-$TAG.irq1" \
      | awk '{ printf "PROXYIRQ rx_irqs=%d\n", $2 - $1 }'
  fi
  ;;

# --- the past-knee discriminators (issue #45 step 2) -------------------------
# Same file-passing shape as snap/report: each ssh call is a fresh shell, and
# the phase-0 snapshot has to outlive the call that took it.
tcpsnap)
  TAG=$1; PH=$2
  [ "$PH" = 0 ] && rm -f "/tmp/nic-$TAG.tcp1"
  tcpsnap > "/tmp/nic-$TAG.tcp$PH"
  [ -s "/tmp/nic-$TAG.tcp$PH" ] || { echo "nstat produced nothing (iproute2 installed?)" >&2; exit 1; }
  echo "tcpsnap $PH ok"
  ;;
tcpdelta)
  TAG=$1
  [ -s "/tmp/nic-$TAG.tcp0" ] && [ -s "/tmp/nic-$TAG.tcp1" ] || { echo "no tcp snapshots for $TAG" >&2; exit 1; }
  tcpdelta "/tmp/nic-$TAG.tcp0" "/tmp/nic-$TAG.tcp1"; echo
  ;;
# Mid-run socket state, the per-socket view the host-global counters cannot
# give: which sockets are sitting in RTO backoff while everyone else idles.
# Every established socket but the control ssh's, so both the client-facing
# and the backend-facing halves of each relay are in the sample. Bounded by
# construction — it takes its n samples and exits — and the raw samples stay
# in /tmp/nic-<tag>.ss<i> for fetching before teardown; `sssummary` reduces
# each to one line for the log. `stop` kills a sampler still running.
sssample)
  TAG=$1; N=$2; IV=$3
  # The previous run's raw samples move aside rather than being overwritten:
  # every run's samples are evidence, and the archive is what gets fetched
  # into docs/research/data/ before teardown.
  mkdir -p /tmp/ss-archive
  for old in "/tmp/nic-$TAG".ss[0-9]*; do
    [ -e "$old" ] && mv "$old" "/tmp/ss-archive/$TAG-$(date +%s)-${old##*.ss}.txt"
  done
  rm -f "/tmp/nic-$TAG".ss[0-9]*
  ( for i in $(seq 1 "$N"); do
      sleep "$IV"
      ss -tin state established '( sport neq :22 and dport neq :22 )' > "/tmp/nic-$TAG.ss$i" 2>/dev/null
    done ) > /dev/null 2>&1 &
  echo $! > "/tmp/nic-$TAG.sspid"
  echo "sampler pid $! ($N x ${IV}s)"
  ;;
sssummary)
  TAG=$1
  for f in "/tmp/nic-$TAG".ss[0-9]*; do
    [ -s "$f" ] || continue
    # `ss -i` prints each socket's tcp_info on the line after its address
    # line (or on the same line, in some iproute2 versions), and with a
    # state filter it omits the State column entirely — so sockets are
    # counted by their `rto:` field, which every tcp_info line carries, and
    # the field patterns are matched on every line so either layout parses.
    awk -v n="${f##*.ss}" '
      {
        for (i = 1; i <= NF; i++) {
          if ($i ~ /^retrans:/) { split(substr($i, 9), r, "/"); cur += r[1]; tot += r[2]; if (r[2] > 0) sr++ }
          else if ($i ~ /^lost:/) lost += substr($i, 6)
          else if ($i ~ /^unacked:/) { if (substr($i, 9) > 0) un++ }
          else if ($i ~ /^backoff:/) { if (substr($i, 9) > 0) bo++ }
          else if ($i ~ /^rto:/) { socks++; v = substr($i, 5) + 0; if (v > rtomax) rtomax = v; if (v >= 400) rtohi++ }
          else if ($i ~ /^cwnd:/) { v = substr($i, 6) + 0; if (cwmin == "" || v < cwmin) cwmin = v }
        }
      }
      END {
        printf "ss[%s] sockets=%d retrans_now=%d retrans_total=%d socks_with_retrans=%d lost=%d unacked_socks=%d backoff_socks=%d rto_max=%d rto_ge400=%d cwnd_min=%s\n", \
          n, socks, cur, tot, sr, lost, un, bo, rtomax, rtohi, (cwmin == "" ? "n/a" : cwmin)
      }' "$f"
  done
  ;;
# zl4's own counters, scraped while the process is still up: bundle
# engagement (ADR-0020's rental row and the fleet-kernel check both read the
# span), the must-stay-zero invariants, the #45 arena counters, and the
# static-tracking coverage count (#47 P5). The stats listener binds loopback
# on this host, which is why the scrape lives here and not on the load host.
ops)
  PORT=$1
  curl -sf --max-time 5 "http://127.0.0.1:$PORT/metrics" | awk '
    function require_metric(key) {
      if (!(key in v)) {
        print "scrape missing required metric " key > "/dev/stderr"
        missing = 1
      }
    }
    function require_uint(key) {
      require_metric(key)
      if ((key in v) && v[key] !~ /^[0-9]+$/) {
        print "scrape malformed required metric " key "=" v[key] > "/dev/stderr"
        missing = 1
      }
    }
    function zc_bucket(path, le) {
      return v["zl4_zc_send_size_bytes_bucket{path=\"" path "\",le=\"" le "\"}"] + 0
    }
    function zc_stat(path, stat) {
      return v["zl4_zc_send_size_bytes_" stat "{path=\"" path "\"}"] + 0
    }
    /^zl4_/ { v[$1] = $2 }
    END {
      for (i = 1; i <= split("cqes recv_bundles recv_bundle_bufs bundle_desync stale_gen stale_free bufs_held buf_exhausted backpressure cq_overflow sq_full napi_ids_tracked zerocopy_sends zc_bytes zc_copied zc_unreported zc_enomem zc_partial zc_held_up zc_held_down zc_no_slot bytes_up bytes_down", required, " "); i++)
        require_uint("zl4_" required[i])
      npaths = split("zerocopy no_slot", paths, " ")
      nles = split("16384 32768 65536 131072 262144 524288 1048576 +Inf", les, " ")
      for (p = 1; p <= npaths; p++) {
        for (l = 1; l <= nles; l++)
          require_metric("zl4_zc_send_size_bytes_bucket{path=\"" paths[p] "\",le=\"" les[l] "\"}")
        require_metric("zl4_zc_send_size_bytes_sum{path=\"" paths[p] "\"}")
        require_metric("zl4_zc_send_size_bytes_count{path=\"" paths[p] "\"}")
      }
      if (missing) exit 1
      b = v["zl4_recv_bundles"] + 0; bb = v["zl4_recv_bundle_bufs"] + 0
      # The zero-copy fields for issue #59: sends and bytes that went zero-copy,
      # the share of relayed bytes that did (three decimals: P1 gates at 0.80),
      # and the ways it fails to deliver or to say so (the kernel copied
      # anyway; the reporting flag refused, below 6.2; the pins refused; a
      # partial). Issue #72 adds the eligible no-slot fallback and cumulative
      # send-size buckets for both outcomes.
      zb = v["zl4_zc_bytes"] + 0; rb = v["zl4_bytes_up"] + v["zl4_bytes_down"]
      # Issue 77 NIC payoff contract section 5: the slot-use mask exists only
      # in a -Dzc-slot-used-mask build. Its absence or a bad value is printed
      # as such, never as 0x00; the rig decides what a row may lack.
      if ("zl4_zc_slot_used_mask" in v) {
        sm = v["zl4_zc_slot_used_mask"]
        slot_mask = (sm ~ /^[0-9]+$/ && sm + 0 <= 255) ? sprintf("0x%02x", sm + 0) : "malformed"
      } else slot_mask = "missing"
      printf "recv_bundles=%d bundle_bufs=%d span=%.1f bundle_desync=%d stale_gen=%d stale_free=%d bufs_held=%d buf_exhausted=%d backpressure=%d cq_overflow=%d sq_full=%d napi_ids_tracked=%d zerocopy_sends=%d zc_bytes=%d zc_share=%.3f zc_copied=%d zc_unreported=%d zc_enomem=%d zc_partial=%d zc_held=%d zc_no_slot=%d", \
        b, bb, (b ? bb / b : 0), v["zl4_bundle_desync"], v["zl4_stale_gen"], v["zl4_stale_free"], \
        v["zl4_bufs_held"], v["zl4_buf_exhausted"], v["zl4_backpressure"], v["zl4_cq_overflow"], \
        v["zl4_sq_full"], v["zl4_napi_ids_tracked"], \
        v["zl4_zerocopy_sends"], zb, (rb ? zb / rb : 0), v["zl4_zc_copied"], v["zl4_zc_unreported"], v["zl4_zc_enomem"], \
        v["zl4_zc_partial"], v["zl4_zc_held_up"] + v["zl4_zc_held_down"], v["zl4_zc_no_slot"]
      printf " zc_slot_used_mask=%s", slot_mask
      printf " zc_size_zc_le16k=%d zc_size_zc_le32k=%d zc_size_zc_le64k=%d zc_size_zc_le128k=%d zc_size_zc_le256k=%d zc_size_zc_le512k=%d zc_size_zc_le1m=%d zc_size_zc_count=%d zc_size_zc_sum=%d", \
        zc_bucket("zerocopy", "16384"), zc_bucket("zerocopy", "32768"), zc_bucket("zerocopy", "65536"), \
        zc_bucket("zerocopy", "131072"), zc_bucket("zerocopy", "262144"), zc_bucket("zerocopy", "524288"), \
        zc_bucket("zerocopy", "1048576"), zc_stat("zerocopy", "count"), zc_stat("zerocopy", "sum")
      printf " zc_size_no_slot_le16k=%d zc_size_no_slot_le32k=%d zc_size_no_slot_le64k=%d zc_size_no_slot_le128k=%d zc_size_no_slot_le256k=%d zc_size_no_slot_le512k=%d zc_size_no_slot_le1m=%d zc_size_no_slot_count=%d zc_size_no_slot_sum=%d\n", \
        zc_bucket("no_slot", "16384"), zc_bucket("no_slot", "32768"), zc_bucket("no_slot", "65536"), \
        zc_bucket("no_slot", "131072"), zc_bucket("no_slot", "262144"), zc_bucket("no_slot", "524288"), \
        zc_bucket("no_slot", "1048576"), zc_stat("no_slot", "count"), zc_stat("no_slot", "sum")
    }'
  ;;

stop)
  TAG=$1
  [ -r "/tmp/nic-$TAG.pids" ] && while read -r P; do kill "$P" 2>/dev/null; done < "/tmp/nic-$TAG.pids"
  [ -r "/tmp/nic-$TAG.sspid" ] && { kill "$(cat "/tmp/nic-$TAG.sspid")" 2>/dev/null; rm -f "/tmp/nic-$TAG.sspid"; }
  sleep 1
  # The safety net covers every contender `startproc` is used for, for the
  # same reason it covers zl4: an orphaned proxy keeps the listen port and the
  # next start would run against two of them, reporting the number as one.
  pkill -x zl4 2>/dev/null
  pkill -x nginx 2>/dev/null
  pkill -x haproxy 2>/dev/null
  echo "stopped"
  ;;

*)
  echo "usage: nic-proxy.sh <iface|info|tune|untune|start|startsplit|startproc|snap|report|tcpsnap|tcpdelta|sssample|sssummary|ops|stop> ..." >&2
  exit 2
  ;;
esac
