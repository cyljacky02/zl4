# zl4

A layer 4 (TCP and UDP) reverse proxy for Linux, written in Zig 0.16 with no
dependencies outside the standard library.

The design goal is to hold a very large number of connections on very little
memory and CPU: shared-nothing workers, one `io_uring` per core, provided
buffer rings so idle connections cost no read buffer, and a data path that
allocates nothing.

---

## Build

```
zig build --release
cp zl4.conf.example zl4.conf     # then edit to taste
./zig-out/bin/zl4 -c zl4.conf
```

Requires Zig 0.16 and Linux 5.19+ (6.0+ recommended — see *Kernel
requirements*). No libc, no external packages.

```
  -c, --config <path>   configuration file (default: ./zl4.conf)
  -t, --test            parse the configuration and exit
  -w, --workers <n>     override the worker count
  -v, --verbose         debug logging (overrides the file's `log` directive)
  -V, --version
```

`zig build test` runs the unit tests.

---

## Architecture

### Shared-nothing workers

One thread per CPU, pinned, each owning:

* its own `io_uring` submission and completion rings,
* its own relay buffer arena and provided-buffer ring,
* its own connection table, UDP session table and timer wheel,
* its own copy of the load-balancer's healthy-backend view.

Nothing on the data path is shared. The only cross-core writes in the whole
system are two atomics per backend (`active`, `consec_fail`) touched once when
a connection opens and once when it closes, plus a version counter that
workers poll to notice health changes.

Listening sockets are **duplicated per worker inside a `SO_REUSEPORT` group**
rather than shared. The kernel hashes incoming connections across the group,
which removes the shared accept queue, the thundering herd, and the lock that
usually comes with them. For UDP the same mechanism hashes on the 4-tuple, so
every packet of a flow lands on the same worker for the flow's whole life —
which is what makes a lock-free, worker-private session table possible.

### Ring configuration

Rings are created with `SINGLE_ISSUER | DEFER_TASKRUN`. This moves completion
processing out of IPI/softirq context and into the worker's own
`io_uring_enter`, which measurably reduces scheduler noise and tail latency.
It also means the ring must be created by the thread that will submit to it,
so each worker builds its own ring (and all of its memory, for NUMA
first-touch locality) on its own thread. If the kernel rejects the modern
flags, setup falls back to a basic ring automatically.

The completion queue is sized at twice the submission queue so multishot
bursts do not overflow.

### The TCP data path

A connection is two independent half-duplex pipelines. Direction 0 carries
client→upstream, direction 1 carries upstream→client. Each direction owns
exactly one multishot receive and at most one in-flight send, so flow control
is a purely local decision and neither half can starve the other.

Receives are **multishot with a provided-buffer ring**: one submission serves
an unbounded number of arrivals, and no memory is committed to a socket until
bytes actually show up. This is the difference between a million idle
connections costing a few megabytes and costing a read buffer each.

Buffers arriving for a direction are chained by buffer id (the chain links
live in side arrays indexed by id, so the chain itself costs no allocation).
When it is time to write, up to 16 chunks are coalesced into a single
`sendmsg`, or a plain `send` when there is only one — the common case. Partial
writes adjust an offset into the head buffer and re-issue.

Above `zerocopy_min` the write is issued as `SENDMSG_ZC`/`SEND_ZC`. Zero-copy
completions arrive twice: once with the byte count, once as a notification
when the kernel is done with the pages. Buffers are held in one of four
per-direction slots until that notification, which lets several zero-copy
writes stay in flight instead of stalling a full round trip waiting for
acknowledgements.

### Flow control

Two independent mechanisms, both necessary:

* **Per-connection.** When a direction's unsent backlog crosses `recv_high`
  the multishot receive is cancelled, and re-armed once the backlog drains
  below half that. One slow destination cannot pin the worker's whole buffer
  pool.
* **Per-worker.** When the buffer ring runs dry the kernel completes receives
  with `ENOBUFS`. Those connections are parked on an intrusive list and
  re-armed the moment buffers are published back to the ring, which happens
  once per event-loop iteration rather than once per buffer.

In testing, a bulk transfer triggered 1206 buffer-exhaustion events and 376
backpressure pauses with zero data loss.

### Lifetime

This is the part that is easy to get wrong with io_uring, so it is worth
stating precisely.

Every submission carries its full identity in `user_data`: object index,
object generation, direction, and a buffer or zero-copy slot id — eight bytes,
no side tables. A connection holds a reference count of outstanding
submissions. It returns to the pool only when every SQE that named it has
produced its final completion, which makes use-after-free structurally
impossible even with multishot receives, zero-copy notifications and
cancellations racing each other. The generation field is a second line of
defence: a completion naming a recycled slot is detected and its buffer
returned rather than leaked.

Teardown cancels **by `user_data`, never by descriptor**. Cancelling by
descriptor would make correctness depend on the order in which cancels and
closes are issued; cancelling by `user_data` does not, and it leaves the
zero-copy notifications — which must still arrive — untouched.

Buffers held by a connection are released at the moment it is freed, not when
it starts closing, because until the reference count reaches zero the kernel
may still be reading from them.

**Descriptors are never closed synchronously while an io_uring operation may
still name them.** An early version issued half-closes as `IORING_OP_SHUTDOWN`;
under load a shutdown occasionally executed after its descriptor had been
closed and recycled, applying the half-close to an unrelated connection that
had inherited the number. `shutdown(2)` never blocks, so it is now a direct
syscall. The same reasoning applies at drain time: an armed multishot accept
holds its own reference to the listening socket, so closing the descriptor is
not enough to take the port out of service, and an async close can be lost
entirely if the worker finishes draining before io_uring issues it.

### UDP

Each flow gets a session keyed on the client address, in a worker-private
chained hash table. The session owns a **connected** upstream socket, which
means the return path is an ordinary multishot receive — no demultiplexing —
and the kernel drops replies from anyone but the chosen backend. An ICMP port
unreachable surfaces as `ECONNREFUSED` on that socket and is reported to the
health machinery.

Replies go back to the client with send-with-address on the shared listening
socket, so no `msghdr` round trip is needed. Each session stores the client
address once in kernel form, in the 28 bytes it actually needs rather than a
128-byte `sockaddr_storage`.

UDP has no flow control, so the only honest response to a backlog is to drop:
sessions shed datagrams beyond 64 in flight, and the drops are counted.

### Load balancing

| Algorithm | Behaviour |
|---|---|
| `p2c` | Pick two backends at random, take the less loaded. **Default.** |
| `least_conn` | Global minimum of active connections, weighted. |
| `round_robin` | Smooth weighted round robin (nginx's algorithm). |
| `hash` | Source-IP affinity via a fixed 2048-entry consistent-hash table. |
| `random` | Weighted random. |

`p2c` is the default because it gets most of the quality of `least_conn`
without the failure mode of a shared-nothing design: with `least_conn`, every
worker independently agrees on the same "least loaded" backend and stampedes
it. Two random choices break that up.

`hash` uses weighted rendezvous hashing to build the table, so removing a
backend only remaps that backend's slots. With uniform weights it degenerates
to picking the largest hash, needing no floating point at all. The table is
fixed size and rebuilt only when the healthy set changes, so lookups are O(1).

### Health checking

One thread probes every backend concurrently — all connects issued, then a
single poll set — so a group of dead backends costs one timeout, not N. Rise
and fall thresholds are configurable. Workers notice through one atomic
version counter and rebuild their local view lazily.

Passive health runs alongside: a run of connect failures ejects a backend
without waiting for the active checker.

If every backend is down the selector fails open rather than blackholing, and
lets the connect attempt decide. This matches haproxy and nginx.

### Timers

A lazy hashed timing wheel. Objects are inserted once and only touched again
when their slot fires, so per-packet activity costs a single timestamp store
rather than a list re-link. On expiry the owner compares the timestamp against
the deadline and either reaps the object or re-arms it.

Entries are doubly linked so an object that dies early can leave the wheel in
O(1) — a pooled index must never be recycled while a stale wheel link still
points at it.

### Graceful shutdown

On `SIGTERM`/`SIGINT` (delivered via `signalfd` to the main thread, with the
signal blocked in every other thread so only one observes it):

1. Listening sockets are shut down and closed. New connections are refused
   immediately; pending SYNs are handed to the rest of the reuseport group
   rather than reset.
2. Established connections keep running until they finish.
3. Anything still alive after `drain_timeout` is closed.

---

## Kernel requirements

| Feature | Minimum |
|---|---|
| Provided buffer rings, multishot receive | 5.19 |
| `SINGLE_ISSUER`, `DEFER_TASKRUN`, send-with-address | 6.0 |
| Multishot `recvmsg` (UDP listener) | 6.0 |
| `SEND_ZC` / `SENDMSG_ZC` | 6.0 / 6.1 |

6.0 or newer is the practical floor. Ring setup falls back gracefully if the
modern flags are rejected, but the UDP path needs 6.0.

Some container runtimes block `io_uring` via seccomp. There is no epoll
fallback; the proxy will fail to start and say so.

---

## Tuning

**On a virtio-net guest, do nothing. Check, then leave the NIC alone.**

An earlier version of this section recommended pinning the NIC's queue
interrupts to the worker cores and called it the largest single factor measured,
worth +32.6% requests per core. **That was measured against the wrong baseline
and the advice was backwards.** Re-measured on 2026-08-30 against a stock NIC —
the box exactly as it boots, no commands run — the same pinning is **-28.9%
requests per core**, over five fresh invocations with non-overlapping ranges
(ADR-0016, and `docs/research/data/2026-08-30-steering/`).

The reason is that the locality is already there. Without `VIRTIO_NET_F_RSS`
this device does not hash: it steers each flow's packets back to the queue the
guest transmitted that flow on. `virtio_net` installs a 1:1 CPU-to-queue XPS map
and matching IRQ hints at boot, so a proxy whose workers sit on cores `0..W-1`
already transmits on exactly *W* queues and already receives their interrupts on
exactly those cores. Pinning all sixteen queues onto eight cores does not add
locality — it halves the traffic per queue and so halves the NAPI batching, and
costs three times as many receive softirqs for the same work.

**What to actually do.** Confirm your workers are on cores `0..W-1` (`affinity
on`, which is the default) and that the NIC has at least as many queues as you
have workers (`ethtool -l`). Then stop. If you want to verify rather than trust
it, check that receive interrupts are landing on the worker cores:

```sh
IF=eth0
DEV=$(basename "$(readlink -f /sys/class/net/$IF/device)")
grep -E "$DEV-input\." /proc/interrupts    # queues 0..W-1 busy, the rest near-idle
for tx in /sys/class/net/$IF/queues/tx-*; do
    echo "$tx $(cat "$tx/xps_cpus")"       # expect a 1:1 map, not all zeros
done
```

All-zero `xps_cpus` is the one state worth fixing, and it is what a previous
"tuning" script may have left behind. Note that `ethtool -L combined N` will
**not** restore the map if the interface is already at *N* queues — an unchanged
channel count does not re-run the driver's affinity setup. Bounce it:
`ethtool -L $IF combined $((N-1)) && ethtool -L $IF combined N`.

<details>
<summary>The pinning recipe this section used to recommend, kept for the record</summary>

Measured at -28.9% requests per core against leaving the NIC alone. It is here
because it is still the right thing on a NIC whose XPS map has been cleared, and
because ADR-0016's `baseline -> affinity` figure of +20.2% is real against that
state. Stop `irqbalance` first or it will drift the affinities back:

```sh
systemctl stop irqbalance
W=8                                   # your worker count
IF=eth0                               # the interface serving your traffic
DEV=$(basename "$(readlink -f /sys/class/net/$IF/device)")
awk -F: -v d="$DEV" '$0 ~ d "-(input|output)\\." { gsub(/ /,"",$1); print $1, $NF }' \
  /proc/interrupts |
while read -r irq name; do
    k=${name##*.}                     # queue index, so input.3 and output.3 pair up
    echo $(( k % W )) > /proc/irq/$irq/smp_affinity_list
done
for tx in /sys/class/net/$IF/queues/tx-*; do
    q=$(basename "$tx"); q=${q#tx-}   # from the NAME: tx-* sorts tx-1 tx-10 tx-2
    printf '%x\n' $(( 1 << (q % W) )) > "$tx/xps_cpus"
done
for rx in /sys/class/net/$IF/queues/rx-*; do echo 0 > "$rx/rps_cpus"; done
```

</details>

zl4 warns at startup when this host has been doing its receive processing
somewhere other than the worker cores, so you do not have to remember to check.
That warning is still the right one: it fires on the state that actually hurts.

**Do not cut the RSS queue count to match the worker count**, which is the
advice usually given alongside the above. Measured here it was actively harmful:
`ethtool -L combined 2` at two workers cost 45% of throughput and doubled p99,
because fewer queues make each poll drain more packets — better CPU efficiency,
worse latency. It is interrupt *placement* that pays, not queue count.

**`reuseport_steer cpu`** goes one step further, handing each connection to the
worker on the core that took its interrupt. It is off by default: on top of the
IRQ pinning above it measured +5.5% requests per core, which did not clear that
configuration's own 12.6% run-to-run spread. It is only correct where the
interrupts are already on the worker cores, so do the pinning first or it will
steer worse than the default hash.

**Memory per worker** is roughly `buffers × buffer_size` for the relay arena,
plus about 136 bytes per connection slot and 92 per UDP session slot. Default
settings come to ~256 MiB of arena per worker at 8192 × 32k. Reduce `buffers`
before reducing `buffer_size` if memory is tight; small buffers mean more
completions per megabyte.

**`recv_high`** bounds how much one connection can hold. The product of
`recv_high` and your expected number of simultaneously-backlogged connections
should stay well under the arena size, or connections will spend their time
parked on buffer exhaustion.

**`zerocopy_min`** is off by default. Zero-copy transmit wins on bulk transfer
and loses on small writes, where page pinning costs more than the copy. Start
around 64k if your traffic is large objects.

**`sqpoll`** dedicates a kernel thread per ring to polling submissions. It
removes the `io_uring_enter` syscall from the hot path but burns a core per
worker. Worth it only at very high submission rates.

**System limits** worth raising for large deployments:

```
net.core.somaxconn
net.ipv4.tcp_max_syn_backlog
net.ipv4.ip_local_port_range      # ephemeral ports for upstream connections
fs.file-max
```

`RLIMIT_NOFILE` is raised to the hard limit automatically at startup. Each TCP
connection costs two descriptors, each UDP session one.

---

## Metrics

`GET /metrics` on the `stats` address, Prometheus text format, aggregated
across workers. Counters worth watching:

| Metric | Meaning |
|---|---|
| `zl4_conns_active` | Should return to zero when idle. A drift means leaked state. |
| `zl4_buf_exhausted` | Receives parked for want of a buffer. Sustained high → raise `buffers`. |
| `zl4_backpressure` | Receives paused by `recv_high`. Normal under bulk load. |
| `zl4_connect_failed` | Upstream connects that exhausted their retries. |
| `zl4_peer_resets` | Relays ended by the peer — reset, aborted, or gone before we could write. Routine; rises with client churn. |
| `zl4_io_errors` | Socket errors that are *not* a peer going away. Should be near zero; investigate if it is not. |
| `zl4_udp_dropped` | Datagrams shed — malformed, no session, or backlogged. |
| `zl4_cq_overflow` | Completions the kernel had to stash. Non-zero means the ring is undersized: raise `sq_entries`. |
| `zl4_sq_full` | Submissions that could not get a ring slot. Should always be zero. |
| `zl4_cqes` / `zl4_enters` | Completions per syscall. Higher is better; this is the batching ratio. |

---

## Layout

| File | Contents |
|---|---|
| `src/main.zig` | CLI, startup, worker supervision, signals |
| `src/worker.zig` | Event loop, completion dispatch, `user_data` encoding |
| `src/tcp.zig` | TCP relay state machine |
| `src/udp.zig` | UDP session relay and flow table |
| `src/bufring.zig` | Relay arena and provided-buffer ring |
| `src/pool.zig` | Slab pool, timing wheel, PRNG |
| `src/upstream.zig` | Backend state and load balancing |
| `src/health.zig` | Active probing |
| `src/proxyproto.zig` | PROXY protocol v1/v2 |
| `src/config.zig` | Configuration model and parser |
| `src/metrics.zig` | Counters and stats endpoint |
| `src/sys.zig` | Syscalls, addresses, logging |

---

> Every design decision, the data behind it, and the ideas that were measured
> and rejected are recorded as ADRs in [`docs/adr/`](docs/adr/).

## Measured against nginx and HAProxy

Benchmarked against nginx 1.24.0 (`stream` module) and HAProxy 2.8.16, all
three configured equivalently: one worker, same echo backend, same load
generator, TCP mode, no TLS. Caveats matter here — see *Benchmark caveats*.

Request/response (small messages, the workload most sensitive to per-message
overhead):

| Workload | zl4 | nginx | HAProxy |
|---|---|---|---|
| 50 conns, 64 B | **86.0k req/s**, p50 561us, p99 925us | 73.1k, p50 687us, p99 1070us | 68.5k, p50 706us, p99 1184us |
| 200 conns, 64 B | **77.0k req/s**, p50 2545us, p99 3855us | 62.4k, p50 3146us, p99 4279us | 59.5k, p50 3342us, p99 5240us |
| 50 conns, 4 KiB | **73.3k req/s**, p50 664us, p99 1065us | 63.4k, p50 787us, p99 1224us | 60.9k, p50 817us, p99 1292us |

Bulk transfer, 4 connections x 128 MiB, median of three runs: zl4 **1399 MB/s**,
nginx 1304 MB/s, HAProxy 849 MB/s. zl4 and nginx are within run-to-run noise
of each other; HAProxy is clearly behind.

Connection churn (connect, one request, close): zl4 **16.7k conn/s**,
nginx 14.7k, HAProxy 13.2k.

Memory holding idle connections — the measurement the buffer-ring design
actually targets:

| | baseline RSS | +4000 conns | +8000 conns | marginal |
|---|---|---|---|---|
| zl4 (2048 x 32k arena) | 91.6 MB | +4 kB | +4 kB | **~0 B/conn** |
| zl4 (512 x 16k arena) | 34.2 MB | — | +4 kB | **~0 B/conn** |
| nginx | 13.1 MB | +37.3 MB | +41.8 MB | ~5.4 kB/conn |
| HAProxy | 16.5 MB | +12.7 MB | +25.9 MB | ~3.2 kB/conn |

Read that honestly: **at eight thousand connections zl4 uses more total memory
than either**, because its cost is nearly all fixed. What it buys is that the
figure does not move — the same 91.6 MB serves 100 connections or 9000, and it
is a number you choose rather than one the traffic chooses for you. The
crossover against HAProxy's linear growth has since been measured directly, on
a 32-vCPU host with both proxies sized for 60000 connections: HAProxy is
smaller up to 18,000 connections and larger from 20,000 up, while zl4's RSS
stays within an 8 kB band — 97,996 to 98,004 kB, i.e. noise — across the whole
range from 2,000 to 28,000. Where the crossover falls depends on how both are
provisioned: sizing the configs for 60000 rather than 9000 raised zl4's floor
to 98.0 MB and HAProxy's to 36.5 MB, and the crossing follows from those two
numbers. ADR-0004 has the per-point tables.

UDP: nginx and zl4 both relay correctly; HAProxy 2.8 has no generic UDP
proxying.

### Benchmark caveats

* **One shared vCPU.** The load generator, the echo backend and the proxy all
  compete for a single core, so absolute numbers are far below what any of
  these proxies does on real hardware. What is meaningful is the comparison:
  identical conditions, only the proxy changed.
* **Bulk results are noisy.** Short bulk runs varied by more than 2x between
  repetitions; an early run had nginx 37% ahead purely by chance. The figures
  above use 128 MiB transfers and three repetitions. Treat any single bulk
  number with suspicion.
* **This is a narrow comparison.** nginx and HAProxy are doing a tiny fraction
  of what they are built for. TLS termination, HTTP awareness, ACLs, rate
  limiting, observability, hitless reload, mature operational tooling — zl4
  has none of it. The numbers say a purpose-built L4 relay on io_uring is
  competitive on the L4 path, not that it is a replacement.

### Where the time actually goes

Under the 50-connection request/response load, zl4's own CPU split is
**87% system, 13% user** (46 vs 316 jiffies over 8 seconds). That number bounds
every optimisation argument: halving all of zl4's userspace work would buy
about 6%, so speculative micro-optimisation of the Zig code is not where the
headroom is. Batching is already at 63 completions per `io_uring_enter` and
4 completions + 2 submissions per relayed request, which is the floor for a
proxy that copies.

Measurements that ruled optimisations *out*, so they are not attempted:

| Idea | Result |
|---|---|
| Smaller buffers for cache locality | No effect: 2k/4k/8k/32k/64k all within noise (85.9k-87.5k req/s). The kernel only touches the bytes it fills, so arena stride does not matter. |
| Finer timer granularity | `tick` 250ms vs 25ms: no change. |
| Smaller submission ring | `sq_entries` 4096 vs 256: no change. |
| Larger buffer pool | Actively harmful before the pre-fault fix; neutral after. |
| BPF sockmap socket splicing | Proven to work, then measured **2-5x slower** than a plain userspace relay at every message size (1 KiB: 935 vs 194 MB/s). It replaces one batched 64 KiB read/write pair with a per-skb BPF invocation plus `sk_psock` queueing. Probe and benchmark kept in `bench/`. |
| `splice` zero-copy relay | `IORING_OP_SPLICE` has no fast-poll path, so idle connections park an io-wq thread each, and it costs four extra descriptors plus pinned pipe memory per connection. Bulk is already at parity with nginx, so the copies are not the limit. |
| Direct descriptors (fixed files) | Would remove one `fget`/`fput` pair per operation, but `getpeername` is unavailable on direct descriptors, which breaks PROXY protocol and source-hash balancing. Not worth the feature loss for a few percent. |

### Multi-core scaling

Measured on a 16-vCPU dedicated host (Debian 13, kernel 6.12), with every role
on its own core — proxy workers on 0-3, four echo backends on 4-7, four load
generators on 8-11 — and the offered load held constant while only the worker
count moved:

| workers | total | vs 1 worker | worst p99 |
|---|---|---|---|
| 1 | 62,247 req/s | 1.00x | 4145us |
| 2 | 119,375 req/s | **1.92x** | 2495us |
| 4 | 228,180 req/s | **3.67x** | 1228us |

The proxy was CPU-saturated in all three cases (99.7-100.5% of the cores it was
given), so this measures proxy capacity rather than offered load. Efficiency is
96% at two workers and 92% at four. Doubling the generators at four workers
*lowered* the total while proxy CPU stayed flat, which is what establishes
228k as the proxy's ceiling and not the harness's.

Note the load generator is single-threaded: one `bench` process applies one
core of load, so any scaling test needs one generator per expected worker.

Repeated on a 32-vCPU host — workers on 0-7, eight backends on 8-15, eight
generators on 16-23 — with 50 connections per worker so that queue depth does
not vary across cases:

| workers | total | vs 1 worker | per core | efficiency |
|---|---|---|---|---|
| 1 | 60,715 req/s | 1.00x | 60,715 | 100% |
| 2 | 105,477 req/s | 1.74x | 52,739 | 87% |
| 4 | 196,838 req/s | 3.24x | 49,210 | 81% |
| 8 | 339,129 req/s | 5.58x | 42,391 | 70% |

It keeps scaling to eight workers, but the per-core loss grows with them, and
some of it belongs to the host rather than to the worker count: the same
four-worker case is 92% efficient on the 16-vCPU host above and 81% here.

### Scaling over a real NIC

The figures above are loopback. Measured on 2026-08-30 across two hosts on a
Linode VPC — zl4 alone on a 16-vCPU box, backends and generators each on their
own core of a 32-vCPU box — the same design scales less well with a wire in the
path, which is what you would expect and had never been checked:

| workers | req/s | vs 1 worker | per worker | efficiency |
|---|---|---|---|---|
| 1 | 45,775 | 1.00x | 45,775 | 100% |
| 2 | 69,447 | 1.52x | 34,724 | 76% |
| 4 | 124,709 | 2.72x | 31,177 | 68% |
| 8 | 200,876 | 4.39x | 25,110 | 55% |

Against loopback's 1.92x / 3.67x / 5.58x and 70% efficiency at eight workers.
The premise holds — throughput still rises monotonically, nothing about the
worker-private structure broke — but the loopback numbers were the optimistic
end. This sweep is the NIC left untuned, which is the configuration that stays
constant as the worker count changes; tuned, the same eight-worker point is
about a third more efficient per core. ADR-0002 has the detail and the caveats,
including that the proxy was at 63-75% of its cores at the low worker counts, so
these are figures at one load point rather than capacity ceilings.

### The multi-core work that is still not done

The design is built for shared-nothing scaling and demonstrably scales to eight
workers, on loopback and over a real NIC. Two things below are now measured, one
remains unverified, and one is still unimplemented:

* **NIC interrupt locality — measured twice, and the second measurement
  reversed it.** Reported here as +32.6% requests per core for no zl4 change at
  all; re-measured 2026-08-30 against a stock NIC rather than against one whose
  XPS map the benchmark had itself cleared, the same tuning is **-28.9%**. On
  virtio-net the driver's own defaults already put each worker's receive
  interrupts on that worker's core, because the device mirrors the transmit
  queue rather than hashing. **Tuning** above now says to check and leave it
  alone; ADR-0016 has both measurements and why they differ.
* **`SO_ATTACH_REUSEPORT_CBPF` CPU-affine steering — built, measured, off by
  default.** A classic BPF program returning `raw_smp_processor_id()` makes the
  kernel hand each connection to the worker already running on the CPU that took
  the interrupt. It is implemented behind `reuseport_steer cpu`, refuses to
  start unless `affinity on` and every worker actually landed on its CPU, and is
  applied to TCP listeners only — UDP's worker-private session table depends on
  the 4-tuple hash pinning a flow for its lifetime, which steering would break.
  Verified to steer: with the NIC cut to one receive queue on CPU 0, one worker
  took all the load and the other seven took none. It stays **off** because the
  gain it measured does not clear that configuration's own run-to-run spread:
  +5.5% against 12.6% on the first rental, and -1.8% against 5-6% on the second
  with five fresh invocations. Unresolved rather than disproved, and not enough
  to make it a default either way. See ADR-0016.
* **`IORING_REGISTER_NAPI` busy-poll.** Still unimplemented and untested.
* **NUMA behaviour.** Each worker allocates and pre-faults its own memory on
  its own thread, which should give first-touch locality, but this is untested.
* **Cross-worker contention — tested, and the loss tracks the port instead.**
  The only shared writes are two atomics per backend on connection open and
  close, on cache-line-isolated state. Running the same load as one process
  with N workers, and as N one-worker processes sharing nothing, changes
  throughput by −2.3% at four workers and +3.5% at eight — sign inconsistent,
  and smaller than the run-to-run spread, so the atomics are not supported as
  the cause without being excluded as a small contributor. What does move the
  number is the *listening port*: N processes on N separate ports beat N
  processes in one reuseport group by 11.3% at four workers, which is the one
  gap here that clears the noise. The loss lives in the kernel's shared
  listener path and in how flows map onto workers. Whether it is the reuseport
  group itself or flow locality is still open. A real NIC was expected to
  separate them and did not: over a NIC the two configurations come out level
  (+0.5%, inside the spread), but removing the listening port there also removes
  interrupt locality, so both move at once and can cancel. See ADR-0002.

### What benchmarking found

Comparing against mature implementations exposed a real defect. zl4's p99.9
was five to ten times worse than either competitor — 50 ms against nginx's
5 ms at 200 connections — while its median was better. The tail was
insensitive to every tunable except buffer arena size, which pointed at
first-touch page faults: the arena was mapped lazily and hinted with
`MADV_HUGEPAGE`, so the first pass through the buffer ring took a 2 MiB
huge-page fault per buffer on live traffic, and a fault requiring compaction
costs tens of milliseconds. Pre-faulting the arena at startup collapsed the
tail by an order of magnitude and made zl4 competitive on p99.9 as well as
p50. That fix is in `sys.mapAnon`.

## Status

Exercised end to end against real backends on Linux 6.18:

* 1 MiB and 16 MiB echoes byte-exact
* 1600 concurrent connections, zero failures
* 241 MB/s relayed and 3352 connections/second churn on a single shared vCPU
* UDP across a single flow and across many distinct flows
* 50 abruptly reset connections absorbed without disturbing anything else
* Health ejection and recovery, and failover around a permanently dead backend
* Graceful drain: new connections refused immediately, in-flight ones completed
* PROXY protocol v1 and v2 decoded correctly by a real receiver, with the
  client's true source port and the proxy's listen address intact
* Zero-copy transmit above threshold: 74 `SENDMSG_ZC` submissions, 33.5 MB
  byte-exact in each direction, every buffer returned
* No descriptor leak after a thousand connections (13 fds at rest)

Not yet exercised: **IPv6 end to end** — parsing, formatting and PROXY
protocol v6 encoding are unit-tested, but the test environment has no IPv6
stack, so the socket path is unproven. There is no epoll fallback and no
runtime configuration reload.
