#!/bin/bash
# zl4 over a real NIC — ADR-0002's third open question, and the measurement
# ADR-0016 has been deferring for.
#
# Runs ON the load host. The proxy is a second machine in the same datacentre on
# a VPC private network, driven over ssh through `bench/nic-proxy.sh`:
#
#   load host   backends + generators + this script
#   proxy host  zl4, and nothing else
#
# Why two hosts at all. Every sweep in this directory so far ran over loopback,
# which has no interrupt, no RSS hash and no driver. Three things follow, and
# they are the three this script exists to settle:
#
#   1. Whether the scaling result survives a NIC at all. Loopback delivers
#      packets on the sending core; a NIC delivers them wherever the hash and
#      the IRQ affinity say. That is a different machine from the proxy's point
#      of view, and ADR-0002 lists it as untested.
#
#   2. Where ADR-0002's per-core loss lives. That sweep showed the loss does not
#      track anything zl4's workers share, but does track the listening port:
#      W processes on W ports beat W processes in one reuseport group by 11.3%.
#      Removing the port removes the group AND gives each generator its own
#      dedicated worker, and loopback has no way to separate those. A NIC does:
#      pinning queue i's interrupt to CPU i makes flow locality something you
#      can switch on and off without touching the group.
#
#   3. What `SO_ATTACH_REUSEPORT_CBPF` is worth. Its program returns
#      `raw_smp_processor_id()`, so on loopback it steers by the sender's core
#      and measures nothing. Here it steers by the core that took the NIC
#      interrupt, which is the mechanism as designed.
#
# The cases, at one worker count, same offered load, only the path from wire to
# worker moving. Five of them as of the second 2026-08-30 rental; the third
# rental the same day added four more — the textbook configuration itself, and
# the software steering the textbook adds on top of it — and three were added
# after it for the fourth rental (2026-08-31), which ran all three: two for
# zl4's io_uring busy-poll knob, and RFS with an RPS mask beside its flow
# tables:
#
#   stock      one zl4, W workers, one reuseport group, and the NIC exactly as
#              the driver leaves it at boot: virtnet_set_affinity's own IRQ
#              hints and its own 1:1 CPU-to-queue XPS map. THIS is the state an
#              operator who has run no tuning is actually in, and it is the
#              honest denominator for "what is tuning worth".
#
#              It is a different state from `baseline`, which is strictly worse
#              than stock: `untune` clears XPS by hand and never puts it back
#              (measured 2026-08-30 — its `ethtool -L combined $MAXQ` runs on an
#              interface already at $MAXQ, and an unchanged channel count does
#              not re-run virtnet_set_affinity, so nothing reinstalls the map).
#              Quoting `baseline -> affinity` as the value of tuning therefore
#              credits tuning with re-enabling an XPS map that was never off on
#              anyone's real machine.
#   baseline   one zl4, W workers, one reuseport group. NIC untuned: default
#              queue count, receive IRQs spread over every CPU, AND XPS off.
#              Reproducible rather than realistic — irqbalance is stopped
#              throughout, so this is where the kernel leaves things, not where
#              irqbalance would drift them during a run. Retained because every
#              number recorded before 2026-08-30 is against it.
#   affinity   same zl4, same group. Both halves of queue k's interrupt pinned
#              to cpu k%W, XPS to match, RPS off. The queue COUNT is left
#              alone, so on a sixteen-queue NIC this is two queues per worker
#              core — which is what `q8` below exists to separate, and what
#              the third rental measured as the whole of this case's cost.
#              No zl4 change at all.
#   steer      same as `affinity`, plus the CBPF program: the kernel hands each
#              connection to the worker on the CPU that took its interrupt.
#   ports      W single-worker zl4s on W ports, generator i to port i. No
#              reuseport group at all — the loopback `ports` case, over a NIC,
#              and NIC-tuned exactly as `affinity` and `steer`.
#   q8         `affinity` with the queue count cut to W: `ethtool -L combined
#              W`, then queue k's IRQ pair to cpu k and XPS to match — 1:1.
#              THIS is what the tuning guides actually prescribe: as many
#              queues as cores that will service them, one interrupt per core.
#              `affinity` is not that — it keeps all sixteen queues and maps
#              them two per worker core. Named for the eight workers it was
#              measured at; it is `NIC_QUEUES=W` at any W.
#   rps        `stock` plus RPS: rps_cpus on every receive queue set to the
#              worker cores, so protocol processing is spread over them by
#              flow hash. The worker cores rather than every CPU, so the CPU
#              budget stays equal to `stock` and only the choice of core moves.
#   rfs        `stock` plus RFS: net.core.rps_sock_flow_entries and per-queue
#              rps_flow_cnt, no RPS mask. Each packet is steered to the CPU
#              that last called recvmsg on its socket.
#   rpsrfs     `rfs` plus the `rps` mask: the flow tables AND rps_cpus on the
#              worker cores. The guides enable RFS with the two flow-table
#              files alone and describe it as riding on RPS's backlog path;
#              the third rental set the tables alone, and the mask beside
#              them is the untested half of that pairing. In get_rps_cpu
#              (net/core/dev.c) the socket flow table is consulted first and
#              the map is the fallback, so the two cases differ only for a
#              packet whose flow the table does not know: the SYN and the
#              handshake ACK on the listening side and the SYN-ACK on the
#              upstream side, since accept() and the first sendmsg record a
#              flow before any recvmsg, plus the odd flow sharing a slot of
#              the 32768-entry socket table. Those take the mask here and
#              stay on the interrupt's CPU in `rfs`.
#   defer      `stock` plus software interrupt coalescing:
#              napi_defer_hard_irqs and gro_flush_timeout, the kernel's own
#              time-based batching for a device that has none of its own.
#   napi       `stock` plus zl4's `napi_busy_poll`: a worker with nothing to
#              complete polls its sockets' NIC queues for NAPI_USECS before it
#              sleeps on the interrupt (IORING_REGISTER_NAPI). CPU for latency,
#              and on this device plausibly batching for latency too — a
#              packet a poll finds is one fewer in the next interrupt's batch.
#   napidefer  `defer` plus `napi_busy_poll` with `napi_prefer_busy_poll on`:
#              the kernel's IRQ-mitigation mode (napi.rst), where the busy poll
#              keeps the queue's interrupt masked and gro_flush_timeout re-arms
#              it. Two knobs on top of stock, so read it against `defer`.
#   napistatic `napi` plus `napi_tracking static` (issue #47): the same busy
#              poll over a queue list zl4 registers itself from each accepted
#              and connected socket's SO_INCOMING_NAPI_ID, instead of the
#              kernel learning it per poll arm. Kernel 6.13+ only; zl4 refuses
#              to start on older ones, so a run on the wrong box drops loudly.
#              Read it against `napi`: same loop, minus the per-event
#              bookkeeping, polled set fixed by construction.
#
# Read as comparisons, and only some of them are clean:
#
#   stock -> affinity      what free NIC tuning is worth TO AN OPERATOR, and
#                          the only one of these that answers that question.
#                          `stock` is the state a machine boots in. It needs no
#                          code, so it is the bar any code has to clear.
#
#   baseline -> affinity   the same gap measured against XPS-off instead, which
#                          is the number ADR-0016 and every pre-2026-08-30 run
#                          quoted as "the largest free win on real hardware".
#                          It OVERSTATES the win: `untune` clears XPS and never
#                          restores it, so part of what tuning appears to buy is
#                          tuning undoing the harness's own damage. Retained
#                          only so older numbers stay comparable.
#
#                          Confounded by CPU budget, and the run prints what
#                          you need to see it. zl4 is masked to cores 0..W-1
#                          but softirq is not: untuned, receive processing
#                          spreads over every core and much of it lands on
#                          cores the proxy cannot use, which is free capacity
#                          that tuning then moves ONTO the worker cores. So
#                          `affinity` may be doing the same work with less of
#                          the machine. Read the PROXYHOST line before the
#                          throughput gap — it splits busy jiffies at the
#                          worker-core boundary for exactly this reason.
#
#   affinity -> steer      what CBPF steering buys ON TOP of the interrupts
#                          already being in the right place. This is the whole
#                          ADR-0016 question and the one comparison here where
#                          a single thing moves: same processes, same group,
#                          same NIC configuration, same CPU budget, and the
#                          only difference is which worker the kernel picks.
#                          It is deliberately not measured against `baseline`,
#                          which would credit steering with the tuning's win.
#
#   steer -> ports         CONFOUNDED, and retained anyway as the comparator
#                          against the loopback result rather than as evidence
#                          about the group. Do not quote it without this.
#
#                          The tempting reading — "if steer meets ports, the
#                          group costs nothing" — does not hold on a NIC. In
#                          `ports` a connection reaches proxy i by destination
#                          port, but its packets interrupt whichever CPU the
#                          RSS hash chose, so about (W-1)/W of flows are
#                          handled on a core other than the one that took
#                          their interrupt. `ports` therefore removes the
#                          group AND removes interrupt locality, while `steer`
#                          keeps the group and has locality. Two things move,
#                          in opposite directions.
#
#                          This is the same shape as `scatter` in
#                          bench/shared.sh: a case kept for what it does say,
#                          with the limitation stated rather than trusted.
#                          Separating the group cleanly would need the NIC to
#                          steer by destination port (ntuple filters), which
#                          virtio-net does not offer.
#
#   stock -> q8            whether the textbook, done as written, beats
#                          leaving the NIC alone. `affinity` was never that
#                          question. If q8 lands at stock, then stock IS the
#                          textbook configuration, reached without a command:
#                          a proxy on cores 0..W-1 transmits on W queues,
#                          receive mirrors onto those W, and the driver's own
#                          hints put them on those cores — and stock ->
#                          affinity was measuring two queues per core against
#                          one, not tuning against none.
#
#   q8 -> affinity         the same locality with one queue per core against
#                          two. The batching claim, isolated.
#
#   stock -> rps, rfs      what the software steering costs on a device where
#                          receive already lands on the owning worker's core.
#                          RPS moves about (W-1)/W of packets to a different
#                          core by hash and pays a backlog queue and an IPI for
#                          each; RFS should find the packet already on the
#                          right core and pay only the per-packet lookup.
#
#   rfs -> rpsrfs          what the mask adds beside the flow tables. Under
#                          `rr`'s held-open connections only the handshake
#                          packets are unknown to the socket table, so this
#                          should be zero by construction; a gap here means
#                          flows the table does not know, or a mask beyond
#                          the worker cores (see RPS_MASK). What the mask is
#                          worth under connection churn, this load cannot say.
#                          (Measured 2026-08-31: −2.1%, inside spread.)
#   rps -> rpsrfs          whether RFS engages at all, which stock -> rfs
#                          cannot show: on this device an RFS that agrees with
#                          where packets already are and one that never
#                          engaged both measure as stock, and the third rental
#                          read no softnet_stat. With the map set, a known
#                          flow overrides it, so an engaged RFS recovers what
#                          rps lost and an unengaged one leaves rpsrfs at rps.
#                          One knob apart in each direction, so both clean.
#                          (Measured 2026-08-31: +33.7% — RFS engages.)
#
#   stock -> defer         whether batching is the lever at all. If stock wins
#                          on polls per packet, deferring the interrupt should
#                          win more — and cost latency, which the p99 line
#                          shows. (Measured: −12.1% per core at 50 µs, +7.1%
#                          at 200 µs — the timeout must clear the ~140 µs
#                          turnaround.)
#
#   stock -> napi          what io_uring busy polling is worth on its own.
#                          per_core should fall — spin time is proxy CPU — and
#                          p99 should fall with it; which moves more is the
#                          result. (Measured 2026-08-31: per_core −23% to −29%
#                          at 50/100/200 µs; p99 only at 100 µs, −25%.)
#
#   defer -> napidefer     the same with the interrupt kept masked, against
#                          the deferral it needs. Clean against defer only;
#                          against stock two knobs move. (Measured 2026-08-31:
#                          −32.7% per core — the interrupts go, the spin costs
#                          more than they did.)
#
#   napi -> napistatic     the same poll over a queue list zl4 registers itself
#                          (issue #47). Clean: one directive moves. (Measured
#                          2026-09-03 on 7.1.8: per_core −0.3% at c256, p99
#                          26.1 vs 25.2 ms — equal within the round spread;
#                          ids settle at every RX queue per worker.)
#
# What this script cannot tell you. It reports one worker count per invocation,
# and the numbers from a single invocation understate the error bar: repeats
# inside one invocation share a process, pre-faulted arenas and one page
# placement. Loopback measured 8.2% within an invocation against −2.3% across
# six fresh ones. Drive it with `bench/nic-rounds.sh`, which resamples across
# fresh invocations and rotates the case order, and quote that spread.
#
# Deploying. Nothing here provisions anything; both hosts are expected to
# already hold the files below, and the paths are what RPROXY and nic-proxy.sh's
# own ZL4 default to. Both binaries are libc-free, so they are built on the
# workstation and copied — there is no toolchain on either host:
#
#   load host   /root/zl4-bench/{bench,lib.sh,nic.sh,nic-rounds.sh,nic-scale.sh}
#               /root/zl4-bench/{nic-load.sh,nic-steer-probe.sh}
#               /root/zl4-bench/conf/zl4-scale.conf
#   proxy host  /root/zl4-bench/{zl4,lib.sh,nic-proxy.sh,nic-probe.sh}
#               + ethtool installed
#
# nic-probe.sh is not optional. The `stock` case sets the NIC through it, and a
# missing copy would leave `stock` running on whatever state the previous case
# left — tuned, in most rotations — and reporting that as the untuned box. The
# run checks for it rather than trusting the deploy.
#
#   zig build --release -Dtarget=x86_64-linux
#   zig build-exe bench/bench.zig -target x86_64-linux -OReleaseFast -fstrip
#
# Copied from Windows, every one of these needs `sed -i 's/\r$//'` on arrival or
# bash rejects each line. The load host also needs an ssh key on the proxy: this
# script drives the proxy from here, not from the workstation.
#
# Usage: bench/nic.sh [workers]
#   PROXY=<vpc-ip>    required, the proxy host's VPC address
#   PROXY_SSH=<user@host>  ssh target for control traffic (default root@$PROXY)
#   RPROXY=<path>     nic-proxy.sh on the proxy host (default as above)
#   SELF=<vpc-ip>     this host's VPC address (default: autodetected)
#   ORDER="..."       case order, for the rotation; any of the cases above
#   NIC_QUEUES=n      also cut the NIC to n receive queues in the tuned cases.
#                     Off by default — see the note in nic-proxy.sh's `tune`.
#                     `q8` is this at n=W, as its own case.
#   RPS_MASK=hex      rps_cpus for `rps` and `rpsrfs` (default: the worker
#                     cores, which keeps the CPU budget equal to `stock`; a
#                     wider mask moves packets off the worker cores in BOTH
#                     cases — every hashed packet in `rps`, the unknown ones
#                     in `rpsrfs` — so run `rpsrfs` at the default)
#   RFS_SOCK=n RFS_FLOW=n
#                     rps_sock_flow_entries and per-queue rps_flow_cnt for
#                     `rfs` and `rpsrfs` (default 32768 and 2048 — entries over
#                     16 queues, the split Documentation/networking/scaling.rst
#                     suggests)
#   DEFER_IRQS=n DEFER_USECS=n
#                     napi_defer_hard_irqs and gro_flush_timeout for `defer`
#                     (default 2 and 50)
#   NAPI_USECS=n      zl4's napi_busy_poll for `napi`, `napidefer` and
#                     `napistatic` (default 50)
#   BACKENDS=n LOADGENS=n CONNS=n SIZE=n SECS=n REPEATS=n
#   CONNDIST=1        sample per-worker zl4_worker_conns_active at mid-run and
#                     print DIST lines (issue #39's A3 evidence). zl4 cases only.
set -u

B=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$B/lib.sh"
BENCH=${BENCH:-$B/bench}
CONF=${CONF:-$B/conf/zl4-scale.conf}
SSH="ssh -o BatchMode=yes -o StrictHostKeyChecking=no"

: "${PROXY:?set PROXY to the VPC address of the proxy host}"
PROXY_SSH=${PROXY_SSH:-root@$PROXY}
RPROXY=${RPROXY:-/root/zl4-bench/nic-proxy.sh}
RPROBE=${RPROBE:-/root/zl4-bench/nic-probe.sh}

for f in "$BENCH" "$CONF"; do
  [ -e "$f" ] || { echo "missing: $f" >&2; exit 1; }
done

NPROC=$(nproc)
W=${1:-4}
# Bounded before anything divides by it or hands it to taskset as a range.
case "$W" in
  ''|*[!0-9]*) echo "workers must be a positive integer, got '$W'" >&2; exit 1 ;;
esac
[ "$W" -ge 1 ] || { echo "workers must be at least 1, got $W" >&2; exit 1; }
# On the load host every core runs a backend or a generator, so the ceiling is
# half what a single-host sweep allows: the proxy's workers are on the other
# machine and cost nothing here.
BACKENDS=${BACKENDS:-$W}
LOADGENS=${LOADGENS:-$W}
# Bounded like W above: both divide a percentage denominator further down, and
# a zero there aborts the run mid-measurement rather than at the argument.
for v in BACKENDS LOADGENS; do
  eval "n=\$$v"
  case "$n" in ''|*[!0-9]*) echo "$v must be a positive integer, got '$n'" >&2; exit 1 ;; esac
  [ "$n" -ge 1 ] || { echo "$v must be at least 1, got $n" >&2; exit 1; }
done
SECS=${SECS:-15}
CONNS=${CONNS:-48}
SIZE=${SIZE:-64}
REPEATS=${REPEATS:-3}
ORDER=${ORDER:-"stock baseline affinity steer ports"}
# The software-steering cases' knobs. The RPS mask is the worker cores, as a
# single hex word — correct while W stays under 32, which nic-proxy.sh's `tune`
# guards for the same reason and no host here approaches.
RPS_MASK=${RPS_MASK:-$(printf '%x' $(( (1 << (W < 32 ? W : 31)) - 1 )))}
RFS_SOCK=${RFS_SOCK:-32768}
RFS_FLOW=${RFS_FLOW:-2048}
DEFER_IRQS=${DEFER_IRQS:-2}
DEFER_USECS=${DEFER_USECS:-50}
NAPI_USECS=${NAPI_USECS:-50}

# This host's VPC address: what the proxy's `server` lines must point at. Taken
# from the route to the proxy rather than guessed, because these hosts also have
# a public interface and pointing the backends at that one would send every
# relayed byte out through the internet-facing path and quietly measure it.
SELF=${SELF:-$(ip -o -4 route get "$PROXY" 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i+1)}')}
[ -n "${SELF:-}" ] || { echo "could not determine this host's address toward $PROXY; set SELF" >&2; exit 1; }

# Roles on THIS host: backends first, then generators. Nothing here is the
# proxy, so the layout starts at core 0.
layout_init 0 "$BACKENDS" "$LOADGENS"

echo "=== environment ==="
echo "load host  $(uname -r), $NPROC cores, vpc $SELF"
echo "proxy host $PROXY (control: $PROXY_SSH)"
# Boot ids beside every number (issue #45 step 2, item d), as threeway.sh
# prints them: a table is only comparable within one boot, and the id is
# what proves two logs share one. The proxy's kernel is in `info` below.
echo "boot       load=$(cat /proc/sys/kernel/random/boot_id)  proxy=$($SSH "$PROXY_SSH" "cat /proc/sys/kernel/random/boot_id" 2>/dev/null | tr -d '\r')"
IFACE=$($SSH "$PROXY_SSH" "bash $RPROXY iface $PROXY" 2>/dev/null | tr -d '\r')
[ -n "$IFACE" ] || { echo "could not determine the proxy's VPC interface" >&2; exit 1; }
$SSH "$PROXY_SSH" "bash $RPROXY info $IFACE" 2>&1 | sed 's/^/  /'
echo "workers under test: $W"
echo "layout (load host): backends ${BE_CORE0}-$(( GEN_CORE0 - 1 ))  generators ${GEN_CORE0}-$(( NEEDED - 1 ))  spare $(( NPROC - NEEDED ))"
echo "load: ${LOADGENS} generators x ${CONNS} conns x ${SIZE}B, ${SECS}s, ${REPEATS} repeats per case"
echo "order: $ORDER"
layout_check "$NPROC" "$W" "$W"
# Every case offers the same load — LOADGENS generators of CONNS connections —
# and only the path from wire to worker moves. `ports` is the one case that
# spreads those generators over W proxies rather than one, so an indivisible
# generator count would leave some proxies with more generators than others and
# make that case's number a property of the remainder.
[ $(( LOADGENS % W )) -eq 0 ] || { echo "!! LOADGENS=$LOADGENS is not divisible by W=$W: the ports case would load its proxies unevenly" >&2; exit 1; }
echo

ulimit -n 65535 2>/dev/null

# --- backends ---------------------------------------------------------------
# Bound to 0.0.0.0, not loopback: the proxy reaches them across the VPC.
BE=()
for i in $(seq 0 $(( BACKENDS - 1 ))); do
  taskset -c $(( BE_CORE0 + i )) "$BENCH" server "0.0.0.0:$(( 9500 + i ))" >/dev/null 2>&1 &
  BE+=($!)
done
sleep 1

cleanup() {
  kill "${BE[@]}" 2>/dev/null
  $SSH "$PROXY_SSH" "bash $RPROXY stop nic" >/dev/null 2>&1
}
trap cleanup EXIT INT TERM

# Configs are generated here and copied over, so the proxy host holds no state
# this script did not put there this run.
gen_case_confs() {
  local mode=$1 tmp
  tmp=$(mktemp -d)
  if [ "$mode" = ports ]; then
    for i in $(seq 0 $(( W - 1 ))); do
      BE_HOST=$SELF gen_conf "$CONF" 1 "$BACKENDS" $(( 8400 + i )) $(( 9700 + i )) off "$tmp/nic-$i.conf"
    done
  else
    # `steer` is the same configuration as `affinity` plus one directive, so
    # that the only difference between those two cases is the BPF program.
    BE_HOST=$SELF gen_conf "$CONF" "$W" "$BACKENDS" 8400 9700 on "$tmp/nic.conf"
    [ "$mode" = steer ] && echo "reuseport_steer cpu" >> "$tmp/nic.conf"
    # `napi` is `stock` plus one directive. `napidefer` adds the prefer flag;
    # its NIC-side half, the `defer` knob, is applied in run_once. zl4 refuses
    # to start if the kernel cannot register the poll, so a `napi` run on the
    # wrong kernel fails loudly rather than measuring `stock` under its name.
    case "$mode" in
      napi)       echo "napi_busy_poll ${NAPI_USECS}us" >> "$tmp/nic.conf" ;;
      napidefer)  printf 'napi_busy_poll %sus\nnapi_prefer_busy_poll on\n' "$NAPI_USECS" >> "$tmp/nic.conf" ;;
      napistatic) printf 'napi_busy_poll %sus\nnapi_tracking static\n' "$NAPI_USECS" >> "$tmp/nic.conf" ;;
    esac
  fi
  scp -q -o BatchMode=yes -o StrictHostKeyChecking=no "$tmp"/*.conf "$PROXY_SSH:/tmp/" 2>/dev/null
  rm -rf "$tmp"
}

stop_proxy() { $SSH "$PROXY_SSH" "bash $RPROXY stop nic" >/dev/null 2>&1; }

# --- one measurement --------------------------------------------------------
run_once() {
  local mode=$1 rep=$2
  gen_case_confs "$mode"

  # Every case starts from software steering OFF, whatever the previous case
  # set. RPS masks, RFS flow tables and IRQ deferral are the boot state on this
  # kernel (all zero — `info` records it at the top of the run) and nothing in
  # the NIC setup below touches them, so without this an `rps` case would leak
  # its mask into the `stock` that follows it in the rotation — and
  # `driverdefault` would not notice, since it asserts the queue count and the
  # XPS map, not these.
  $SSH "$PROXY_SSH" "bash $RPROXY swreset $IFACE" >/dev/null 2>&1 \
    || { echo "    !! $mode: swreset failed on $IFACE — dropping this run" >&2; return 1; }

  case "$mode" in
    # `driverdefault` bounces the channel count to force virtnet_set_affinity to
    # run. Setting the count to the value it already holds is a no-op and would
    # leave whatever the previous case wrote — which is exactly how `untune`
    # came to leave XPS off permanently rather than restoring it.
    # Checked, unlike `baseline` and the tuned cases, because this one can fail
    # in a way that still produces a plausible number: a missing nic-probe.sh
    # or a driver that declined to reinstall its map leaves the NIC in whatever
    # state the PREVIOUS case set, and most rotations put a tuned case
    # immediately before `stock`. That would report the tuned box as the untuned
    # one and shrink the gap this case exists to measure, silently.
    # `rps`, `rfs`, `rpsrfs`, `defer`, `napi`, `napidefer` and `napistatic`
    # are `stock` plus a knob or two, so they start here too.
    stock|rps|rfs|rpsrfs|defer|napi|napidefer|napistatic)
              $SSH "$PROXY_SSH" "bash $RPROBE driverdefault $IFACE" >/dev/null 2>&1 \
                || { echo "    !! $mode: driverdefault failed on $IFACE — dropping this run" >&2; return 1; } ;;
    baseline) $SSH "$PROXY_SSH" "bash $RPROXY untune $IFACE" >/dev/null 2>&1 ;;
    # The textbook: as many queues as worker cores, then the same 1:1 pinning
    # `tune` always does — which with W queues IS 1:1 rather than two per core.
    # `tune` asserts the count it set, and its confirmation line goes into the
    # log, so the count a `q8` run actually ran at is on the record rather
    # than assumed: a `q8` left at sixteen queues is an `affinity` run under
    # q8's name, and the number would look perfectly plausible.
    q8)       $SSH "$PROXY_SSH" "NIC_QUEUES=$W bash $RPROXY tune $IFACE $W" 2>&1 | grep -E '^tuned|^!!' | sed 's/^/    /'
              [ "${PIPESTATUS[0]}" = 0 ] || { echo "    !! q8: tune failed on $IFACE — dropping this run" >&2; return 1; } ;;
    *)        $SSH "$PROXY_SSH" "NIC_QUEUES='${NIC_QUEUES:-}' bash $RPROXY tune $IFACE $W" >/dev/null 2>&1 \
                || { echo "    !! $mode: tune failed on $IFACE — dropping this run" >&2; return 1; } ;;
  esac
  # The knobs each software case adds — one each, or for `rpsrfs` the `rps`
  # and `rfs` subcommands back to back. Every confirmation line goes into the
  # log rather than /dev/null, so the run records the values it ran under, and
  # a failed write drops the run: a `rps` whose mask did not take is a `stock`
  # run under another name, and a `rpsrfs` that got one of its two knobs is a
  # `rps` or an `rfs` under another name.
  local rps_knob="rps $IFACE $RPS_MASK" rfs_knob="rfs $IFACE $RFS_SOCK $RFS_FLOW"
  local knobs=() knob
  case "$mode" in
    rps)    knobs=("$rps_knob") ;;
    rfs)    knobs=("$rfs_knob") ;;
    rpsrfs) knobs=("$rps_knob" "$rfs_knob") ;;
    defer|napidefer) knobs=("defer $IFACE $DEFER_IRQS $DEFER_USECS") ;;
  esac
  for knob in "${knobs[@]}"; do
    $SSH "$PROXY_SSH" "bash $RPROXY $knob" 2>&1 | sed 's/^/    /'
    [ "${PIPESTATUS[0]}" = 0 ] || { echo "    !! $mode: setup failed on $IFACE — dropping this run" >&2; return 1; }
  done

  if [ "$mode" = ports ]; then
    $SSH "$PROXY_SSH" "bash $RPROXY startsplit nic $W /tmp/nic" >/dev/null || return 1
  else
    $SSH "$PROXY_SSH" "bash $RPROXY start nic /tmp/nic.conf $W" >/dev/null || return 1
  fi
  # The busy-poll cases' only proof of application is zl4's own log line — the
  # NIC state says nothing about it — so it is read back into this log, the
  # way every other case's knob line is, and a run without it is dropped.
  # `napistatic`'s line must also carry `tracking=static`: a static run whose
  # register fell back to dynamic would be a `napi` run under static's name.
  case "$mode" in
    napi|napidefer)
      $SSH "$PROXY_SSH" "grep -m1 'napi busy poll:' /tmp/nic-nic.log" 2>/dev/null | sed 's/^/    /'
      [ "${PIPESTATUS[0]}" = 0 ] || { echo "    !! $mode: zl4 did not report the poll registered; dropping this run" >&2; stop_proxy; return 1; }
      ;;
    napistatic)
      $SSH "$PROXY_SSH" "grep -m1 'napi busy poll:.*tracking=static' /tmp/nic-nic.log" 2>/dev/null | sed 's/^/    /'
      [ "${PIPESTATUS[0]}" = 0 ] || { echo "    !! $mode: zl4 did not report static tracking registered; dropping this run" >&2; stop_proxy; return 1; }
      ;;
  esac

  local BE0 GEN0 BE1 GEN1
  BE0=$(cpu_busy $BE_CORE0 $BACKENDS)
  GEN0=$(cpu_busy $GEN_CORE0 $LOADGENS)
  # Every one of these is checked. `snap` and `report` pass state through files
  # on the proxy, so a dropped ssh does not fail loudly — it leaves the previous
  # case's phase-1 files in place and `report` happily subtracts this run's
  # phase 0 from the last run's phase 1, printing a confident CPU and softirq
  # line for a window that never existed.
  # Every failure past this point must stop the proxy before returning. An
  # orphaned zl4 keeps its socket in the SO_REUSEPORT group, and `start` then
  # overwrites the pid file, so nothing would ever kill it — the next repeat
  # would quietly run against 2xW workers and report the number as its case.
  $SSH "$PROXY_SSH" "bash $RPROXY snap nic 0 $W $IFACE" >/dev/null || { stop_proxy; return 1; }
  # Host-global TCP counters on both hosts (lib.sh's tcpsnap), so the
  # loss-and-RTO deltas issue #45 wants sit beside every past-knee number
  # this script produces too, not only the three-way's.
  timeout 20 $SSH "$PROXY_SSH" "bash $RPROXY tcpsnap nic 0" >/dev/null || { stop_proxy; return 1; }
  tcpsnap > /tmp/nic-tcp0
  [ -s /tmp/nic-tcp0 ] || { echo "    !! $mode: nstat produced nothing on the load host — dropping this run" >&2; stop_proxy; return 1; }

  local P=()
  rm -f /tmp/nic-rr-*.txt
  for i in $(seq 0 $(( LOADGENS - 1 ))); do
    # In `ports` each generator talks to its own proxy process, which is what
    # gives that case its locality; in every other case they all share one
    # port and the kernel decides which worker each connection reaches.
    local port=8400
    if [ "$mode" = ports ]; then port=$(( 8400 + (i % W) )); fi
    taskset -c $(( GEN_CORE0 + i )) "$BENCH" rr "$PROXY:$port" "$CONNS" "$SIZE" "$SECS" \
      >/tmp/nic-rr-$i.txt 2>&1 &
    P+=($!)
  done
  # A3's discriminating evidence (issue #39): per-worker active-connection
  # counts, sampled at mid-run when every generator's connections are up and
  # none have begun tearing down. A joint case serves every worker's gauge on
  # one stats port; `ports` serves worker="0" on each process's own, so the
  # worker index there is the process index. Scraped over ssh because the
  # stats listener binds loopback on the proxy. Launched in the background so
  # the sample lands mid-window rather than after it, and waited on below so
  # its DIST lines are in the log before this run's summary.
  # Bounded like every other wait on the process under test: each ssh gets a
  # timeout and the curl its own --max-time, so a wedged proxy cannot hang
  # the harness from inside its measurement window (the workflow-hang
  # lesson). The lines go through a file rather than straight to stdout so
  # that an empty scrape is visible as an empty file — absent A3 evidence is
  # a FINDING, not a silently thinner data set.
  local DISTPID=
  if [ "${CONNDIST:-0}" = 1 ]; then
    (
      sleep $(( SECS / 2 ))
      if [ "$mode" = ports ]; then
        for d in $(seq 0 $(( W - 1 ))); do
          timeout 20 $SSH "$PROXY_SSH" "curl -sf --max-time 5 http://127.0.0.1:$(( 9700 + d ))/metrics" \
            | awk -v m="$mode" -v w="$d" \
              '/^zl4_worker_conns_active/ { print "DIST " m " worker=" w " conns=" $2 }'
        done
      else
        timeout 20 $SSH "$PROXY_SSH" "curl -sf --max-time 5 http://127.0.0.1:9700/metrics" \
          | awk -v m="$mode" '/^zl4_worker_conns_active\{/ {
              t = $1; sub(/.*worker="/, "", t); sub(/".*/, "", t)
              print "DIST " m " worker=" t " conns=" $2 }'
      fi
    ) > /tmp/nic-dist.txt &
    DISTPID=$!
  fi
  wait "${P[@]}"
  if [ -n "$DISTPID" ]; then
    wait "$DISTPID" 2>/dev/null
    if [ -s /tmp/nic-dist.txt ]; then
      cat /tmp/nic-dist.txt
    else
      # Eight leading spaces: nic-rounds.sh's terminal filter passes
      # '^        !!' lines through, and a FINDING only the full log sees is
      # a FINDING the session summary silently lacks.
      echo "        !! FINDING $mode: CONNDIST scrape returned nothing — A3 evidence missing from this run"
    fi
  fi

  $SSH "$PROXY_SSH" "bash $RPROXY snap nic 1 $W $IFACE" >/dev/null || { stop_proxy; return 1; }
  BE1=$(cpu_busy $BE_CORE0 $BACKENDS)
  GEN1=$(cpu_busy $GEN_CORE0 $LOADGENS)
  timeout 20 $SSH "$PROXY_SSH" "bash $RPROXY tcpsnap nic 1" >/dev/null || { stop_proxy; return 1; }
  tcpsnap > /tmp/nic-tcp1
  [ -s /tmp/nic-tcp1 ] || { echo "    !! $mode: nstat produced nothing on the load host — dropping this run" >&2; stop_proxy; return 1; }
  # zl4's own counters, while it is still up: the static-tracking coverage
  # count is #47's P5 and only exists in the process. Joint cases only — the
  # `ports` case runs W processes on W stats ports and its per-process
  # counters are the CONNDIST scrape's business. Missing evidence is `?`.
  local OPS="?"
  if [ "$mode" != ports ]; then
    OPS=$(timeout 20 $SSH "$PROXY_SSH" "bash $RPROXY ops 9700" 2>/dev/null) || OPS="?"
  fi

  local REP
  REP=$($SSH "$PROXY_SSH" "bash $RPROXY report nic $W" 2>/dev/null) || { stop_proxy; return 1; }
  local TCPP
  TCPP=$(timeout 20 $SSH "$PROXY_SSH" "bash $RPROXY tcpdelta nic" 2>/dev/null) || TCPP="?"
  stop_proxy

  local TOTAL P99 ERRS BEPCT GENPCT
  TOTAL=$(cat /tmp/nic-rr-*.txt | awk '{for (i = 1; i < NF; i++) if ($(i+1) == "req/s") s += $i} END {printf "%.0f", s}')
  P99=$(cat /tmp/nic-rr-*.txt | sed -n 's/.*p99=\([0-9]*\)us.*/\1/p' | sort -n | tail -1)
  P99=${P99:-0}
  ERRS=$(cat /tmp/nic-rr-*.txt | sed -n 's/.*errors=\([0-9]*\).*/\1/p' | awk '{s += $1} END {print s + 0}')
  BEPCT=$(( 100 * (BE1 - BE0) / (BACKENDS * SECS * 100) ))
  GENPCT=$(( 100 * (GEN1 - GEN0) / (LOADGENS * SECS * 100) ))

  echo "    rep $rep  total=$TOTAL req/s  worst_p99=${P99}us  errors=$ERRS"
  echo "    ops      $OPS"
  echo "    tcp_proxy $TCPP"
  echo "    tcp_load  $(tcpdelta /tmp/nic-tcp0 /tmp/nic-tcp1)"
  echo "$REP" | grep -E '^PROXYCPU' | awk '{printf "    proxy    %s/%s jiffies (%s%% of its cores) over %ss\n", $2, $3, $4, $5}'
  echo "$REP" | grep -E '^PROXYSPREAD' | sed 's/^PROXYSPREAD/    workers /'
  echo "$REP" | grep -E '^PROXYHOST' | sed 's/^PROXYHOST/    hostcpu /'
  echo "$REP" | grep -E '^PROXYRX' | sed 's/^PROXYRX/    net_rx  /'
  # Per-CPU receive softirqs, on one line. This is the evidence for whether
  # steering had anything even to inherit: it hands each connection to the
  # worker on the interrupt's CPU, so if the NIC spreads interrupts unevenly
  # across cores 0..W-1 then steering reproduces that imbalance in the workers,
  # while the 4-tuple hash it replaces would have evened it out. An uneven
  # worker spread in the `steer` case means nothing without this line next to
  # it — it is the difference between "steering is bad" and "this NIC's RSS is".
  echo "$REP" | sed -n 's/^  rx cpu\([0-9]*\) \([0-9]*\)/\1:\2/p' | tr '\n' ' ' \
    | sed 's/^/    rx_cpu  /; s/$/\n/'
  # The batching claim in one line: receive packets, hardware receive
  # interrupts and NET_RX invocations over the window, and packets per
  # interrupt. Packets per REQUEST is beside it because a configuration that
  # changes how ACKs coalesce changes the packet count itself, and the softirq
  # and interrupt counts would follow it for a reason that is not batching.
  echo "$REP" | awk -v t="$TOTAL" -v el="$(echo "$REP" | awk '/^PROXYCPU/ { print $5 }')" '
    /^PROXYPKT/ { sub(/rx=/, "", $2); sub(/tx=/, "", $3); rx = $2; tx = $3 }
    /^PROXYIRQ/ { sub(/rx_irqs=/, "", $2); irq = $2 }
    /^PROXYRX/  { sub(/total=/, "", $2); nrx = $2 }
    END {
      if (rx == "") exit
      printf "    packets  rx=%d tx=%d over %ss; rx_irqs=%d net_rx=%d; per rx irq: %.1f packets; per request: %.2f rx packets\n", \
        rx, tx, el, irq, nrx, (irq ? rx / irq : 0), (t * el ? rx / (t * el) : 0)
    }'
  echo "    backends ${BEPCT}% of ${BACKENDS} cores"
  echo "    gens     ${GENPCT}% of ${LOADGENS} cores"

  # Requests per core-second of proxy CPU: throughput normalised by the CPU it
  # actually cost. This is the primary comparison here, and the throughput
  # figure above is not, for a reason worth stating plainly.
  #
  # `rr` holds a fixed number of connections open, so throughput is concurrency
  # over latency. A configuration that does the same work with less CPU shows up
  # as spare capacity rather than as more requests, and cannot be pushed to its
  # ceiling without raising the load — and raising the load past the knee makes
  # every case worse (measured: 223k at 128 connections per generator against
  # 187k at 256, with p99 going from 18ms to 58ms). So comparing throughput at
  # one load point ranks configurations by latency at that point, while this
  # ranks them by how much work they get out of a core. Both are reported; only
  # this one is safe to compare across cases that differ in efficiency.
  local EFF
  EFF=$(echo "$REP" | awk -v t="$TOTAL" '
    /^PROXYCPU/ { used = $2; el = $5 }
    END { printf "%.0f", (used > 0 && el > 0 ? t * el * 100 / used : 0) }')
  echo "    per_core ${EFF} req/s per core of proxy cpu"

  # The guards, in two kinds, and which kind each one is took a measurement to
  # settle. A DEFECT means this run did not measure its own case and is dropped
  # from the median — a printed "do not aggregate this" that the aggregator then
  # aggregates is not a guard. A WARNING describes a property of the
  # configuration rather than a fault in the run, and dropping those would
  # delete whole cases and, worse, delete them selectively.
  local DEFECT=0
  if [ "$ERRS" -gt 0 ]; then
    echo "        !! $ERRS errors: run dropped, not aggregated"
    DEFECT=1
  fi
  [ "$BEPCT" -ge 90 ] && echo "        !! backends saturated: this is a backend measurement, not a proxy one"
  [ "$GENPCT" -ge 90 ] && echo "        !! generators saturated: offered load may be harness-bound"

  # The guard this bench needed and loopback did not. `rr` holds a fixed number
  # of connections in flight, so throughput is concurrency divided by latency:
  # a case with spare CPU and worse latency loses on throughput while having
  # MORE capacity, not less. Loopback never showed this because its latency
  # barely moved between cases; a NIC's does — cutting the queue count batches
  # harder, which trades latency for CPU and was measured at 35% proxy CPU with
  # throughput halved. Unless the proxy is near its ceiling in EVERY case, the
  # comparison ranks latency at one concurrency and says nothing about capacity.
  # A WARNING, not a defect — and it started as a defect until the runs showed
  # why that was wrong. The tuned cases sit at 82-83% of their cores while
  # delivering MORE throughput than the untuned case at 96%, because tuning made
  # the proxy cheaper per request rather than faster. Dropping unsaturated runs
  # would therefore have discarded exactly the configurations that won, and kept
  # the one that burned the most CPU. What it does mean is that the throughput
  # number is specific to this load point; the per_core figure above is not.
  local PCPU
  PCPU=$(echo "$REP" | sed -n 's/^PROXYCPU [0-9]* [0-9]* \([0-9]*\).*/\1/p')
  PCPU=${PCPU:-0}
  [ "$PCPU" -lt 85 ] && echo "        !! proxy at ${PCPU}% of its cores: compare per_core, not throughput"
  local SPREAD
  SPREAD=$(echo "$REP" | sed -n 's/^PROXYSPREAD //p')
  # Unevenness is a WARNING here and a defect in shared.sh, and the difference
  # is the NIC. On loopback an uneven spread meant the connection hash landed
  # badly — a fluke of one run. Here it is systematic and expected in the tuned
  # cases: receive softirq runs on the worker cores, so a worker whose core also
  # carries more interrupts gets less of its own work done. Measured at 0.8%
  # untuned against 25-27% tuned, in runs that were faster, not slower. Dropping
  # those would delete every tuned case. Read it beside the rx_cpu line, which
  # says whether the imbalance came from the NIC.
  #
  # A failed snapshot is still a defect: that is missing evidence, not a result.
  spread_is_uneven "$SPREAD"
  case $? in
    0) echo "        !! uneven worker load: expected when tuned, check rx_cpu below" ;;
    2) echo "        !! worker CPU snapshot failed: evenness unknown, run dropped"; DEFECT=1 ;;
  esac
  # On a NIC the bytes have to fit through the link, which loopback never had to
  # do. At 64B round trips this is far from the cap; the check exists so that a
  # larger SIZE cannot quietly turn this into a measurement of the wire.
  awk -v t="$TOTAL" -v s="$SIZE" 'BEGIN {
    gbps = t * s * 2 * 8 / 1e9
    if (gbps > 3) printf "        !! %.1f Gbps offered: approaching the link cap, not the proxy\n", gbps
  }'
  echo
  [ "$DEFECT" = 0 ] || return 2
  LAST_TOTAL=$TOTAL
  LAST_EFF=$EFF
  LAST_P99=$P99
  LAST_CPU=$PCPU
}

# --- one case: repeat, then emit a single median ----------------------------
# One RESULT per case per INVOCATION, from the median of the repeats — the same
# contract bench/shared.sh emits for bench/rounds.sh. Emitting one per repeat
# instead would let nic-rounds.sh count correlated repeats as independent
# samples and report a min-max spread diluted by exactly the within-invocation
# correlation it exists to see past.
# The median proper: the middle value, or the mean of the two middle values
# for an even count. Until 2026-08-30 this took the LOWER middle for an even
# count, so every "median of 2 repeats" in a log recorded before that date —
# both 2026-08-30 rentals ran REPEATS=2 — is the lower of the two. The
# per-repeat values are in the full logs; the data READMEs say what moves when
# they are recomputed (nothing, beyond two points).
median_of() {
  printf '%s\n' "$@" | sort -n | awk '{ a[NR] = $1 }
    END { if (NR % 2) print a[(NR + 1) / 2]; else printf "%.0f\n", (a[NR / 2] + a[NR / 2 + 1]) / 2 }'
}

run_case() {
  local mode=$1 r totals=() effs=() p99s=() cpus=() med medeff medp99 medcpu
  # Named in the full log, so the per-repeat lines below can be attributed to
  # their case by a reader or a script without inferring it from the RESULT
  # line that follows them.
  echo "  case $mode"
  for r in $(seq 1 "$REPEATS"); do
    LAST_TOTAL=; LAST_EFF=; LAST_P99=; LAST_CPU=
    run_once "$mode" "$r"
    case $? in
      0) totals+=("$LAST_TOTAL"); effs+=("$LAST_EFF"); p99s+=("$LAST_P99"); cpus+=("$LAST_CPU") ;;
      1) echo "!! $mode rep $r did not run to completion; dropped" >&2 ;;
      2) ;;  # a defect the run already explained on stdout
    esac
  done
  if [ ${#totals[@]} -eq 0 ]; then
    echo "!! $mode: every repeat was dropped; no RESULT emitted" >&2
    echo
    return
  fi
  med=$(median_of "${totals[@]}")
  medeff=$(median_of "${effs[@]}")
  # Latency and proxy CPU travel with the throughput and per-core figures, as
  # medians of the same clean repeats: the load sweep needs both to say where
  # a case saturates and what it pays in p99 to get there.
  medp99=$(median_of "${p99s[@]}")
  medcpu=$(median_of "${cpus[@]}")
  echo "    median total: $med req/s, $medeff req/s per core, worst p99 ${medp99}us, proxy ${medcpu}% of its cores  (from ${#totals[@]}/$REPEATS clean repeats)"
  echo "RESULT $mode $med"
  echo "RESULTEFF $mode $medeff"
  echo "RESULTP99 $mode $medp99"
  echo "RESULTCPU $mode $medcpu"
  echo
}

for mode in $ORDER; do run_case "$mode"; done
echo "=== done ==="
