# zl4

A layer 4 (TCP and UDP) reverse proxy for Linux, written in Zig 0.17 with no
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

Requires Zig 0.17 and Linux 6.12 or newer, with 6.18.60 or newer recommended
(see *Kernel requirements*). No libc, no external packages.

```
  -c, --config <path>   configuration file (default: ./zl4.conf)
  -t, --test            check the configuration's run plan and exit; binds nothing
  -w, --workers <n>     override the worker count
  -v, --verbose         debug logging (overrides the file's `log` directive)
  -V, --version
```

`-V` prints the version from `build.zig.zon`, the commit the binary was built
from, and every setting that differs from a release build, written as the flag
that reproduces it. A release build is `zig build --release -Dtarget=x86_64-linux
-Dcpu=baseline` with every other option at its default, and prints only
`zl4 1.0.0-beta.1 (326ad8c36427)`. A native build adds the host's `-Dtarget` and
`-Dcpu`; a modified debug build of the experimental layout prints, for example,
`zl4 1.0.0-beta.1 (326ad8c36427-dirty) -Dexperimental-zc-slots=8
-Drelease=false -Dcpu=x86_64_v3`. The startup log line begins with the same
string. The commit comes from `git describe`, which makes each
`zig build` re-run `build.zig` instead of reusing its cached configuration;
`-Dcommit=<id>` names the commit instead and skips both, and outside a git
checkout the binary says `unknown commit`.

`-t` and a start compile the same run plan (`src/plan.zig`), so whatever one
refuses, the other refuses with the same lines and exit status 2, before
anything is bound. The plan refuses two endpoints of the same transport and
port whose addresses overlap, because the kernel, not the file, would then
decide which block's servers get the traffic: the same address twice, `0.0.0.0`
with any IPv4 address, `[::]` with anything (zl4 listens dual-stack), and an
IPv4-mapped IPv6 address with the IPv4 address it maps. A `%scope` separates
two IPv6 endpoints only on a link-local address (`fe80::/10`) or `ff01::`/`ff02::`
multicast; Linux ignores it on any other address, so `[::1%1]` and `[::1%2]`
are the same endpoint. The `stats` endpoint
counts as a TCP endpoint. Different addresses, different ports and TCP beside
UDP on one port are fine, and port 0 never collides. It also refuses
`reuseport_steer cpu` that cannot hold whatever the kernel says: with
`affinity off`, with more workers than CPUs, or with no TCP listener.

A plan is intent. `-t` binds no socket and checks no kernel feature, permission
or capacity, so `configuration OK` does not mean the ports are free or the
kernel is new enough. A start checks the kernel (*Kernel requirements*), binds,
and reports what it got (`N/M workers running`, N of the M configured workers
serving); a port another program holds
fails there, with exit status 1.

Before its first bind, a start claims every transport and port it will bind
(`src/claim.zig`), all of them or none. Without that, a second zl4 run on a
serving run's port would join its `SO_REUSEPORT` groups, as any socket of the
same user may, and take part of its traffic the moment it bound. A claim is an
abstract Unix socket named `zl4/endpoint/<tcp|udp>/<port>`, so it lives in the
network namespace like the port and is freed when the run exits, crash
included. One run owns a port across every address: a second run naming
`0.0.0.0`, `[::]`, a mapped, `%scope` or merely different address of that port
is refused too, with exit status 1, a line naming its endpoint, the port and
the owner's pid, and nothing bound. Another port, or TCP beside UDP on one
port, is another claim. A freed claim does not prove the old sockets have
left the kernel, so a start also checks that a plain bind of each endpoint is
not refused with `ADDRINUSE` (with `transparent`, where the listener has it). The kernel can release a run's sockets some
milliseconds after the run has exited, because an io_uring is torn down
asynchronously. A start that finds one still bound therefore holds its claims
and asks again until `start_wait` is spent (1 s by default, at most 10 s, 0 for
no wait), then refuses with exit status 1 (`EndpointStillBound`). It says once
that it waited, for what and how long. It waits for sockets alone: a claim held
by a run that is alive (`EndpointClaimed`), a policy socket path that exists
and every other obstacle refuse the start at once. To replace a run, stop it,
see it exit, and start the new one; there is no overlapping handover.

The default comes from the lag as measured (ADR-0008): at most 12.4 ms with one
accept pending and 44 ms with 8,000 relays open, growing with the operations in
flight. What the wait costs is that a port held by a program that takes no
claim is reported `start_wait` later. The wait cannot tell the two apart.

The claim coordinates zl4 runs and nothing else. It does not stop another
program binding the port: one of the same user can still join zl4's group
after zl4 has bound, and any program can occupy a claim's name. It means
nothing across hosts or network namespaces. Where the port must be exclusive,
the deployment has to enforce it: a dedicated network namespace, a separate
user, or a firewall.

Tagged releases are x86_64-linux archives on the repository's GitHub releases;
[`docs/releases/`](docs/releases/) has each version's notes and how a release
is cut.

`zig build test` runs the unit tests. The relay's own (`relay:` in `src/tcp.zig`)
build their worker through `init`, feed it completions, and read back the entries
it queues on its ring and the buffers it gives back (`src/test_worker.zig`). They
run in every build, with or without evidence capture.

While editing, `zig build test-compile -Dtarget=x86_64-linux -fincremental --watch` keeps
the eight Linux test artifacts compiled in Debug and rebuilds on each save. Those are
the proxy's six build variants, the benchmark's and the attempt store's. After a
one-file edit, the artifact that changed recompiled in 13–22 ms, against about a
second for a fresh build. It only compiles, so it also works on a non-Linux host;
running the tests needs Linux.

The portable evidence roots (recorder, request evidence, payload, manifest, analyzer)
are not in that step. `zig build test-evidence` builds and runs them on any host, and
adding `--watch` repeats that on each save.

### Cells and resource receipts

A **cell** groups listeners the operator allows to interfere with each other,
and says what they ask for. A listener joins one with a `cell <name>`
directive:

```
cell dns {
    protect    data           # data | control | recovery; repeat for more
    max_flows  4096           # a cap the cell asks for
    min_flows  256            # room the cell asks to keep
    guarantee  best_effort    # or `enforced`: see "Enforced cells" below
    overload   refuse_new     # default; send limits require explicit `shed`
    recovery   pinned         # the only recovery policy this build has
    deadline   500ms          # objective: `burst` bytes within `deadline`
    burst      64k
    link_rate  unknown        # bits/s as you declare it; zl4 never measures it
}
listen udp 192.0.2.10:53 { cell dns  server 10.0.0.9:53 }
```

**A configuration without `cell` keeps its meaning.** Every listener that
names no cell is in the implicit cell `default`: best effort,
`overload refuse_new`, `recovery pinned`, protecting nothing. That is what
zl4 did before cells existed. A new flow that finds no slot, descriptor or
source port is refused and counted, and established flows carry on. Health
checks choose only new assignments: an established TCP relay or UDP binding
keeps its backend. No overload or migration policy is selected for you.

**Declared is not enforced** in a `best_effort` cell, the default. It
reserves nothing. Every cell shares each worker's connection and session
slots, relay buffers and submission queue. They also share the process's
descriptors and the network namespace's automatic source ports. `-t` and a
start say so on a `contention:` line. The plan refuses what it cannot keep,
or what contradicts itself, with exit status 2 before any bind. It refuses:

- a listener naming two cells or an undeclared one, a cell declared twice,
  a cell with no listener, and a cell named `default`
- `min_flows` above the cell's own `max_flows`
- minima that add up to more than `max_conns`
- `overload queue`, `overload shed` without a send limit or shared reserve,
  `recovery move`, and `min_moves` (this build moves no flow; below)
- budgets outside the enforced envelope (below)
- a `burst` without a `deadline`
- a `burst` that the declared `link_rate` cannot carry within the deadline.
  At 1024k bit/s, 500 ms carries 65,536 bytes.

The plan accepts the rest as requests, and labels each objective by what
backs it. `status=unverified` means the link rate is unknown.
`status=declared` means the operator stated the rate and zl4 did not measure
it. Neither is a bound zl4 verified. Only the `enforced by zl4` line lists
verified bounds, such as slots per worker and whole datagrams.

#### Enforced cells (#182)

`guarantee enforced` enables UDP binding admission. With `max_flows` alone,
`overload refuse_new` remains the default: only new bindings are refused at
that cap. Send or retained-buffer limits need **`overload shed`** in the
cell. This explicitly permits dropping whole datagrams **on established as
well as new flows, in either direction**, before queueing. A reserve can
force a sibling to shed: every cell sharing that arena must explicitly
consent, including a named `best_effort` sibling with no cap of its own.
An implicit cell cannot consent. The plan rejects conflicting requests;
it does not silently change a policy.

```
cell bulk {
    guarantee         enforced
    overload          shed
    max_bytes         24k    # pending payload bytes per worker, both directions
    flow_max_bytes    8k     # pending payload bytes per flow
    max_buffers       40     # relay buffers its flows hold at once, per worker
    max_pending       20     # UDP sends in flight, per worker; empty ones count
    flow_max_pending  8      # UDP sends in flight per flow (1-64)
    max_flows         4096   # bindings at once, process-wide
}
cell quiet {
    guarantee         enforced
    overload          shed
    min_buffers       16     # per worker: every other UDP holder leaves these
}
listen udp 0.0.0.0:5301 { cell bulk max_buffers 32 max_pending 16 max_bytes 16k server 10.0.0.9:53 }
listen udp 0.0.0.0:5302 { cell quiet server 10.0.0.8:53 }
```

- A UDP send is admitted only if its flow, its listener, its cell and the
  worker's reserve all have room. Two listeners that each fit their own
  `max_buffers` are still bounded by their cell's, and no number of
  compliant cells takes a buffer another cell's `min_buffers` is owed.
- `max_bytes` counts actual UDP payload, not allocated buffer size, headers
  or wire overhead. A listener and its cell each count sends in both
  directions on that worker. `flow_max_bytes` and `flow_max_pending` follow
  a flow through replacement while old sends settle. Empty datagrams use
  one operation and zero bytes. Empty requests still retain a receive buffer;
  empty replies do not.
- What binds is shed whole before it is queued: counted once in
  `zl4_udp_rejected{direction,reason="budget"}` and once in
  `zl4_cell_shed{cell,scope="flow|listener|cell|reserve",kind="pending|buffers|bytes"}`.
  The first datagram is checked before a binding is acquired. A denied
  replacement trigger keeps the original binding and counts a deferred
  move (`zl4_udp_moves_refused{reason="budget"}`); the product remains pinned.
  Nothing is truncated and nothing waits. Only queued sends incur charges.
  Each send is released once, by its
  own completion, whether its binding is open or retiring.
- `max_flows` counts a binding from before its socket exists until its slot
  is free, after its last completion, so retiring bindings and a
  replacement being made both count. A new flow above it is refused under
  `zl4_udp_flows_refused{reason="cell_flows"}`; a move is deferred.
- Retiring bindings (#187). A binding replaced by a move, or closed with
  operations still in flight, retires: it has left lookup but keeps its
  slot, flow credit and sends until its last completion. A cell
  may bound that overlap: `flow_max_retiring N` (a flow's replaced
  generations still retiring) and `max_retiring N` (the cell's retiring
  bindings, per worker), each at least 1, enforced cells only, no
  `overload shed` needed. A move that would retire one more than either
  waits: deferred under `zl4_udp_moves_refused{reason="retiring"}` and
  `zl4_cell_moves_deferred{cell,scope="flow|cell"}`; the flow keeps its
  binding and the datagram that asked is dropped. New flows are never
  refused for it, and the limits count retiring bindings, never open ones.
  The product has no movement policy (#162 is held), so this matters only
  where a move is made.
- Source ports (#187). An ended binding's source port is still its cell's
  until it has rested (see [UDP](#udp)): `zl4_cell_ports_resting`, on top of
  `max_flows`, which no longer counts it. `max_source_ports N`, per worker,
  bounds the ports the cell has in all: those of its open flows, of its
  retiring bindings, and at rest. At the limit its new flows are refused and
  its moves deferred, under `reuse_distance`. Without it a cell whose flows
  end quickly, say because its backend is gone, can come to have every port
  there is. Cells that each declare theirs cannot take one another's, where
  the limits times the workers add up to no more than the automatic ports.
- Buffer and send budgets are per worker; the kernel's hash still picks each
  flow's worker. They count buffers zl4 retains: the kernel picks a buffer
  for an arriving datagram before zl4 sees it, so one that is then shed
  holds it until the next flush. Kernel socket and qdisc queues are not
  charged.

The envelope. Refused with exit status 2 before any bind: a TCP listener in
an enforced cell (a TCP relay is bounded only by `recv_high` per direction;
zl4 does not defer a TCP receive at a cell budget); `min_flows` in an
enforced cell (a flow reserve would need a free slot on the worker the hash
picks); `min_buffers` in a run with any TCP listener (a TCP receive could
take reserved buffers); an enforced cell with nothing to enforce; budgets in
a `best_effort` cell (except consent to a sibling's reserve) or on a
listener outside an enforced one; a zero send or buffer cap, a
buffer cap above the arena (`buffers`), `min_buffers` above `max_buffers`,
`flow_max_pending` above 64, and reserves summing to more than the arena;
`max_retiring`, `flow_max_retiring` or `max_source_ports` of 0 or in a
`best_effort` cell.
Refused too: send or buffer limits that would leave a cell beside them no
relay buffer (#185). That is limits whose sum over the other enforced cells
reaches the arena, and limits that bound no number of buffers at all, such as
`max_bytes` alone, since an empty request holds a buffer too. `max_buffers`
or `max_pending` below the arena bounds them, and so does `max_flows` times
`flow_max_pending`. A cell with `min_buffers` has its own reserve and needs
none of this from its neighbours.

The stats endpoint adds, only when some cell is enforced:
`zl4_cell_buffers_held`, `zl4_cell_buffers_peak` (the most any one worker
held), `zl4_cell_pending`, `zl4_cell_pending_peak`, `zl4_cell_pending_bytes`,
`zl4_cell_pending_bytes_peak`, `zl4_cell_flows`, `zl4_cell_flows_peak` and `zl4_cell_flows_refused` per
enforced cell, with `zl4_cell_flows_active`, `zl4_cell_flows_retiring`,
`zl4_cell_flows_retiring_peak` (the most on any one worker),
`zl4_cell_flows_allocatable` (credits left under `max_flows`, absent without
one), `zl4_cell_ports_resting`, `zl4_cell_ports_resting_peak` (the most on any
one worker) and `zl4_cell_moves_deferred{cell,scope}` (#187); `zl4_cell_shed` per cell; and `zl4_listener_buffers_held`,
`zl4_listener_buffers_peak`, `zl4_listener_pending`,
`zl4_listener_pending_peak`, `zl4_listener_pending_bytes` and
`zl4_listener_pending_bytes_peak` per listener in an enforced cell. Current
levels sum workers; send and buffer peaks are per-worker maxima. Labels are
configuration names and fixed enumerations, never a client.

#### Isolating a quiet service from a busy one (#185)

zl4 isolates **listeners in different cells**, when the busy one is a UDP
listener in an enforced cell whose budgets leave the others their buffers.
Nothing does this by default.

**Out of date since 2026-12-25:** a UDP reply no longer waits for room, so
replies do not hold relay buffers behind a slow path, with or without a cell.
Do not use the `sndbuf 1` below: what does not fit the send buffer is now
dropped at once (`zl4_udp_failed{direction="down",reason="send_buffer_full"}`),
and a buffer that small drops nearly every burst.

The profile, opt-in:

```
buffers     128
buffer_size 4k
cell bulk {
    guarantee    enforced
    overload     shed
    max_buffers  112        # 16 of the 128 stay for everybody else
}
listen udp 0.0.0.0:5301 { cell bulk sndbuf 1 server 10.0.0.9:5301 }
listen udp 0.0.0.0:5302 { cell bulk sndbuf 1 server 10.0.0.9:5302 }
listen udp 0.0.0.0:53   { server 10.0.0.8:53 }
listen tcp 0.0.0.0:443  { server 10.0.0.8:443 }
```

- **The cap does the isolating.** Replies to slow clients hold relay buffers
  until the kernel takes them. At 112 the cell sheds, and the quiet listeners
  still have 16. Leave more where they receive larger bursts.
- **`sndbuf 1` keeps the queue where zl4 counts it.** The kernel raises the
  request to its floor, 4,608 bytes per listening socket (`tb` in
  `ss -uamn`), instead of the default 212,992 of `net.core.wmem_default`. What
  waits beyond it waits in relay buffers, under the cap. The kernel's queue
  is not charged to any budget: count it with the arena.
  With so small a queue the kernel refuses a reply now and then, one or two in
  ten thousand under overload: lost whole, and counted in
  `zl4_udp_failed{direction="down",reason="local_resource"}`.
- **Every reply that waits also costs a kernel thread** on a listener bound to
  `0.0.0.0` or `[::]` (see "UDP"). An empty reply waits without a buffer:
  where servers send them, add `max_pending`.
- **Size the cap by time, not by memory.** 112 datagrams of 1,200 bytes are
  about a second of a 1 Mbit/s path. A larger cap delivers more datagrams
  late, not more in time.

`max_bytes 96000` in the cell beside `max_buffers 112` is the variant called
`Dd` in #184's comparison, where the profile above is `D`. In all four blocks
of that comparison `D` delivered more useful bytes, 8% more in total, and `Dd`
more useful datagrams, 11% more, with a third fewer late ones (1,206 against
1,888). Both kept every quiet message inside 50 ms, and neither won outright.
Take `Dd` where small datagrams matter more than volume. (Record:
`2026-12-21-issue184-matched-cost-v3` in the
[evidence archive](docs/research/2026-12-25-issue167-evidence-archive.md); one
arm64 guest, a 1 Mbit/s shaped path.)

The bound this profile is held to is that of the
[acceptance contract](docs/research/2026-12-22-issue185-contract.md). While
the busy listeners are offered more than their path carries, every message of
the quiet UDP and TCP listeners is answered whole, 99.9% of them within 50 ms,
and none is shed. Within 1 s of the overload's end all are on time again, and
within 10 s nothing is held, pending or parked. It is measured on arm64
laboratory guests. It is not a deadline on your hardware.

**Not provided**, and no setting asks for it:

- **Isolation between clients of one UDP listener.** They share its socket,
  and with it one kernel send queue: a client behind a slow path delays the
  replies to every other client of that listener, and can cost them some.
  `flow_max_pending` and `flow_max_bytes` limit what one flow holds, not that.
  Give clients that need isolation a listener of their own, in another cell.
- **Isolation from a busy TCP listener.** It cannot be in an enforced cell.
  Each direction of a relay is bounded by `recv_high`, and by four times the
  buffers that many bytes fill, but a turn of the ring can bring it 32
  buffers and it takes two to stop it. Size the arena for 64 more for each
  direction of the relays you expect to stall.
- **Isolation of CPU time.** Listeners of one worker share its thread. Offers
  that saturate a worker slow every listener on it.

Each listener's line names its effective cell (`cell=dns`). The stats
endpoint exposes the same mapping as `zl4_listener_cell{proto,listener,cell} 1`.
The listener label retains the numeric `%scope` where Linux binds an IPv6
address to an interface. Port zero asks for a fresh port per bind; `:0#2`
identifies the second `listen` directive, not a port assigned by the kernel.
The health series use the same listener identity prefixed with `tcp/` or `udp/`.

The resources are reported on three lines, kept separate:

- `resources requested:` is what the file asks for. `max_conns` is a limit,
  not an entitlement.
- `resources estimated:` is what that means per worker: `max_conns` split
  evenly, at least 16 slots per worker for each transport served. The
  kernel's hash picks each flow's worker, so one worker can refuse a flow
  while another has room. `descriptors_needed` counts full relay slots alone.
  `stats_listener` and `probe_targets` describe configured auxiliary demand,
  not open sockets or a reservation.
- `resources acquired:` comes from a start only; `-t` says `none`. It reports
  the staged workers, the slots and buffers they set up, `RLIMIT_NOFILE`,
  the descriptors open and free, and the namespace's automatic port range.
  The snapshot follows listener setup, the configured stats bind attempt
  and acquisition of funded check slots. It precedes ordinary probes and
  worker activation. It is not a readiness signal.
  If `/proc/self/fd` cannot be read, both counts are `unknown` and
  `descriptor_ceiling=limit_only`: only `RLIMIT_NOFILE` constrains the
  descriptor part of the calculation. The figures `tcp_relays_at_most`
  (two descriptors each) and `udp_sessions_at_most` (one descriptor and one
  source port each) are separate ceilings, not simultaneously available
  capacity. A warning follows when one is below the number of slots.
  Only acquired Control check slots hold ports for funded checks. Other
  programs can still take unclaimed source ports.

---

## Architecture

### Shared-nothing workers

The worker lifecycle owner is `Workers` in `src/workers.zig`:
`Workers.stage` returns after readiness and configured steering with every
initialized worker staged: its ring and its listening sockets exist, and it
arms nothing, so nothing it is sent is relayed. Main then starts the
auxiliary threads and makes the run's one activation decision (#178, see
"Activation" below), from which the workers serve and the log's single
serving receipt says `N/M workers running`, N serving of M configured. The
stats endpoint says the same without the log: `zl4_workers_configured` (M,
as `zl4_workers` always has), `zl4_workers_started` (threads the start
created) and `zl4_workers_serving` (workers that initialized and were let
serve; one leaves it when its listeners are withdrawn at the stop). A
worker whose thread started but whose `init` failed counts as started, not
serving. Each worker
releases its ring, its memory and its listening sockets on its own thread
only after a drained event-loop return, an `init` failure, or an abandoned
stage. A worker whose `init` fails closes its listening sockets before it
reports the failure, so a partial start serves from staged workers only.
A plan that relies on fixed capacity needs every configured worker: an
evidence build, `reuseport_steer cpu`, or any `guarantee enforced` cell
(its budgets bind on each worker) refuses a partial start with status 1,
naming the reason (#178). Any other plan serves with fewer workers than
configured, as long as one serves, and `activate` warns `partial start`
with both counts. On error, `stage` abandons and joins
everything it started; a rejection after readiness, such as an unmet steering
precondition, releases the staged workers before any of them served, and
the kernel resets a connection that waited on one of their sockets (#176).
The kernel still completes TCP handshakes and queues datagrams on a staged
socket: staging keeps a refused start from relaying, not from being
reachable. Shutdown
calls `stopAndJoin`, which returns once every worker has stopped, then main
joins its auxiliary threads, then `finish` closes the owner's eventfds and
releases the owner's arrays and handle. The fatal-ring exception is bounded
to process shutdown: the worker requests shared stop, synchronously shuts down
and closes its listeners, and retains its ring and all worker backing until
process exit, without claiming a completed drain. Pending eventfd reads use
that retained listener mapping, not owner records, so `finish` may release all
owner arrays but never cleans up retained worker resources from the owner
task. The borrowed `Shared` and stats remain main-owned through that sequence;
main also retains signals and auxiliaries. Lifecycle tests exercise the same
`start`/`stopAndJoin`/`finish` seam.

One thread per CPU, pinned, each owning:

* its own `io_uring` submission and completion rings,
* its own relay buffer arena and provided-buffer ring,
* its own connection table, UDP session table and timer wheel,
* its own copy of the load-balancer's healthy-backend view.

Flows stay worker-private: no connection or UDP session is shared and the
data path takes no lock. What threads do share is a set of atomics, each
listed here and in ADR-0002 with its exceptions:

* Per backend (`upstream.ServerState`, one cache line each), written by
  workers per flow: `active` and `conns` when a TCP connection or UDP
  session is assigned to it, `active` again when that flow ends. Passive
  health adds more: a failed upstream connect increments `fails` and
  `consec_fail`, and a successful one (or a passing check, from the
  health thread) clears a non-zero `consec_fail`. `up` is written by the
  health thread and, when a run of failed connects reaches
  `passive_fail`, by the worker whose connect failed.
* Per listener (`upstream.Group`): the health `version` workers poll to
  notice a change, and four fail-open atomics (`health_changing`,
  bracketing a health transition so a look can tell it overlapped one;
  `fail_open_busy` and `fail_open_dirty`, so one thread at a time looks
  and another marks a change instead of waiting; and `fail_open`, what
  the log last said). They are written at a health transition and when
  fail-open is looked at: by the health thread, by the main thread after
  a publication and on each wake while serving, and by a worker whose
  failed connect ejected a backend. A connection writes them only then.
* Plan-wide: the routing policy's two reader counts (#179). A worker
  increments and decrements one around copying a newly published
  generation; so does each look of a `/metrics` scrape (at most four per
  health-checked listener) and each fail-open look above, including a
  worker's after a passive ejection. Otherwise no connection writes
  them.

Two more structures are shared off the data path (#178; ADR-0002 records
the exception). The started and serving worker counts
(`metrics.WorkerCounts`) are written by the main thread at activation and
by a worker when it withdraws its listeners, and read by `/metrics`. The
store that keeps stderr lines a reader has no room for
(`src/stderr.zig`) is written by whichever thread logs a line, worker
threads included: a compare-and-swap claims room for the line, and the
thread that finds the drain flag free writes kept lines out. Neither is
touched per connection unless that connection logs a line. The upstream
tuning flags (see [Required facilities at startup](#required-facilities-at-startup-177); two per
upstream kernel option) are read when a worker opens an upstream socket
and written the first time a deviation is met. The stop's deadline
(`src/stop_deadline.zig`, #191) is one word, the time the stop was first
asked for, written once by whichever thread sees the request first, and with
it the signal a thread other than main has taken. The last
use of each UDP source port (`src/reuse.zig`, #187) is one word a port, IPv4's
and IPv6's apart, in shared memory, written by the worker that holds the port
and by no other: the kernel gives it to one socket of a family at a time.

Besides the shared state above, the process-wide structure the data path
touches is the kernel's fd table, and it is sized once, before the first thread exists: `presize_fds`
(default on) grows it to `2 × max_conns + 128` entries at startup, plus one
for each source port that can rest when there is a UDP listener. Left to
grow on demand, each doubling is a `synchronize_rcu()` once the process is
multi-threaded — 12–17 ms during which no worker can accept or connect
(issue #52, ADR-0022).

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
first-touch locality) on its own thread. The kernel also refuses
`io_uring_register` on the ring from any other thread, so each worker
releases its ring there too after initialization failure or a drained return:
it unregisters its provided-buffer ring, then closes the ring, which releases
anything else registered on it. A fatal ring return instead withdraws listeners
and retains the ring and worker backing until process exit (ADR-0003, Issue
124 review fix). Ordinary in-flight sends and receives may still access payload
virtual addresses: registering the provided-buffer ring does not pin the
payload arena, and closing a ring alone does not prove quiescence. This is a
shutdown-only lifetime exception, not a cancellation shortcut or completed
drain. Both flags are core kernel features:
before any worker starts, zl4 checks that the kernel accepts them and refuses
to start if it does not (see *Kernel requirements*).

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
Each direction's `SendPipeline` owns that backlog, zero-copy slot state,
buffer releases and send-side evidence, using `BufRing` directly. The worker
alone owns submission references; the pipeline observes but never changes
them (ADR-0028).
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

* **Per-connection.** When a direction's backlog crosses `recv_high` the
  multishot receive is cancelled, and re-armed once the backlog drains below
  half that. The backlog counts everything the connection pins: unsent
  buffers and, since 2026-08-31, bytes held by in-flight zero-copy sends
  awaiting their notification — excluding those was issue #20, and it let a
  slow zero-copy receiver hold 5x what the bound admitted. The bound holds in
  buffers too, at four times the number `recv_high` bytes would fill (64 with
  the defaults): each short message that arrives alone takes a buffer of its
  own, and with bytes alone one relay to a server that had stopped reading
  held all 8,192 buffers with 260 KB of 32-byte messages, and everything else
  on its worker stood still (#185). One slow destination cannot pin the
  worker's whole buffer pool.
* **Per-worker.** When the buffer ring runs dry the kernel completes receives
  with `ENOBUFS`, and a receive submitted into the empty ring fails the same
  way at once. So a receive due while every buffer is held, a TCP
  connection's or a UDP session's or listener's, is parked on an intrusive
  queue instead. Buffers are published back to the ring once per event-loop
  iteration rather than once per buffer. With at least an eighth free each
  iteration tries a batch of up to 32 parked receives, no more than the
  number of free buffers (#28, #125). Below that, each iteration with any
  buffer free gives the oldest parked receive one turn. New arrivals queue
  behind earlier waiters in both cases, so a few returned buffers are not
  stranded behind held ones that may never come back (#143, #183). With no
  buffer free, nothing is submitted. A turn is taken only once the ring has
  room for it: while the ring refuses, every waiter keeps its place, and the
  next iteration, at most a few milliseconds later, tries again.

In testing, a bulk transfer triggered 1206 buffer-exhaustion events and 376
backpressure pauses with zero data loss.

### Idle timeouts

`idle_timeout` ends a TCP relay or a UDP session whose peers have been silent
for that long. Waiting for zl4 is not silence (#185). While every buffer is
held, or the ring refuses submissions, zl4 reads nothing: a peer's bytes, its
end of stream or its datagrams stay in the socket. So when the deadline
passes, zl4 asks the kernel whether anything is there to read.

- **Nothing is.** The peers are idle, and the relay ends on time, shortage or
  not (`zl4_timeouts`).
- **Something is.** The relay is kept (`zl4_local_waits`), and what waited is
  relayed once a buffer is free. That starts the clock again, for one whole
  `idle_timeout`. For UDP a datagram waiting on the listener counts for every
  session of that listener, since nobody knows whose it is before it is read.
- **Something is, but the relay also holds buffers** for a peer that took none
  of its bytes for all of `idle_timeout`. It ends (`zl4_local_wait_closed`).
  Otherwise relays like it could hold the whole arena against each other and
  none would ever end.

A relay that ends while it holds bytes for a peer cuts a stream short, whether
or not anything else waits. Both its connections are then **reset**: each peer
reads an error after what it already has, never an end of stream that would
pass for the whole. A relay with nothing left to pass on ends with a normal
close.

A send that zl4 has prepared and the kernel has not taken yet is zl4's wait
too. The kernel can stop short in a submission, for want of memory, and until
it has the send no peer can have answered it. So the clock starts again each
time an enter leaves a relay's or a session's send behind, and the peer has one
whole `idle_timeout` from when the kernel took it. The kernel takes entries in
order, and a ring that takes nothing ends the worker, so this keeps no relay
for ever. No deadline passes meanwhile, so nothing is counted. For UDP a
listener's receive left behind counts like one that waits for a buffer.

A UDP datagram that zl4 sheds, for a cell's budget or a backlog, starts the
clock again like one it relays: its peer was not silent.

The deadline is judged after everything that had arrived by then, however long
zl4 itself was held up. From the tick that brings it, the worker goes on with
its work, lap by lap and without sleeping, and judges at the end of the first
lap that brings nothing. Under load without a pause no such lap comes, and it
judges after 50 ms. Bytes of a TCP relay that are still unread then count as
arrived all the same. For UDP a datagram may still wait on the listener: its
session can end ahead of it, and the datagram then opens a new one.

So a relay that is kept holds no buffer: it costs its slot and descriptors. It
lasts until a buffer comes back, which the holders' own `idle_timeout` sees
to. Where the holders have `idle_timeout 0`, only their peers or a stop end
the wait. `drain_timeout` and `stop_timeout` apply to every relay as before.

### How a relay ends

A peer that reads an end of stream from zl4 has every byte that zl4 received
for it (#185). It does not follow that the other peer had finished: a relay that
is idle, or that a drain or `half_close off` ends, is closed normally if nothing
is left to pass on, though a stream was still open. Where bytes are lost, or
may be, the connections are **reset**, and a peer reads an error after what it
has.

| What ends the relay | The two connections |
| --- | --- |
| Both peers have ended their streams, and everything is passed on | closed normally |
| A peer resets, or a receive or send fails | reset, whether zl4 held bytes or not: it cannot see what the kernel lost, nor whether the stream was whole |
| `half_close off`, at the first end of stream | reset if bytes are left to pass on the other way, held or not yet read, else closed normally |
| `drain_timeout` | reset if bytes are left to pass on, held or not yet read, else closed normally |
| `idle_timeout` | the same (above) |

A peer that has already been sent its end of stream is closed normally in every
case: its stream was whole, and a reset would take back what it has not read
yet.

Four limits:

- The kernel resets such a peer all the same if zl4 has not read all that the
  peer itself sent: Linux does so when a socket is closed with bytes unread.
  What the peer had not read of its whole stream is then lost to it. An
  example is a backend that answers, ends its stream and resets because the
  client goes on uploading: a slow client gets part of the answer and an
  error. zl4 does not read those bytes before it closes.
- A backend that answers in full and then resets, without ending its stream
  first, gives a slow client a part of the answer and an error, as it does
  without a proxy.
- A stop that `stop_timeout` cuts (status 3), one that a worker gives up
  (status 1, see "Graceful shutdown"), or a kill, promises nothing for what is
  then still open: the kernel closes the sockets, and a peer may read an end of
  stream after a part.
- A client whose backend connection failed, on every try, is closed normally
  with nothing in it.

io_uring can keep a reset to itself. It queues a multishot receive to run again
after every 33rd completion that says more is waiting, and if that run finds
the last bytes, it waits for a wake-up that the reset has already spent (seen
on 6.12.115 and 6.18.68). zl4 counts along and then asks the socket itself, at
most once for 33 buffers. By their source, kernels whose `io_uring/poll.c` does
not say `Multiple refs and HUP, ensure we loop once more`, such as 6.12.0 and
6.18.0, can lose a reset behind fewer bytes too (not tested). There only
`idle_timeout` ends the relay.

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
defence: a completion naming a recycled slot is detected, counted
(`zl4_stale_gen` / `zl4_stale_free` — any non-zero value means the first
line failed and should be reported) and its buffer returned rather than
leaked.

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
entirely if the worker finishes draining before io_uring issues it. The
listener is shut down at once, and its descriptor is closed only once the
kernel has taken every queued entry that names it, as a UDP reply does. The ring can refuse the drain's submit or take only part of it, and what
it takes later must not find the number on another thread's socket. If the
ring never takes them, the descriptor lasts until the process exits.

One submission owner stamps the `user_data` and takes a reference only when
an operation naming a connection or session is successfully queued. Dispatch
validates the object's generation/free state, invokes its handler while that
reference still holds it, drops exactly once on the final completion, then
checks whether it can be freed. Multishot `MORE` and an owed zero-copy
notification keep the reference; handlers change state, not reference counts.
**When the ring refuses work the worker still needs, every event-loop
iteration asks again** for whatever its state still asks for: accept, connect,
receive, send, cancel or close. The tick has no part in it. While something
refused is owed, a wait for completions lasts a millisecond at most, and 5 ms
follow an enter that itself failed; an iteration that finds the ring still
refusing stops at the first refusal. So a long refusal does not spin, and
nothing waits for a tick once it ends. A ring that refuses 65 enters in a row,
about a third of a second, is given up as unusable and the process stops.
A refused connect keeps its chosen backend and socket, and its linked deadline
is reserved with it, all or nothing. Ordinary UDP datagrams are still shed and
counted, not retained for retry. A refused close leaves descriptor ownership
with the object; a refused cancel leaves cancellation debt. The worker re-arms
tick/wake controls before entering the ring and checks stop on every run lap.
Receive retirement retains in-flight cancellation state until the final CQE
without re-arming; parked receives are woken by the buffers each event-loop
iteration publishes, in bulk at an eighth of the ring and one turn at a time
below it, never by the tick (ADR-0006, #183).

### UDP

Each flow gets a session keyed on the listener, client address and port, and
eligible reply source, in a worker-private chained hash table. One client
reaching two unicast VIPs uses two sessions and two upstream sockets. The
`hash` balancer still uses only the client's IP. Each session owns a
**connected** upstream socket, which
means the return path is an ordinary multishot receive — no demultiplexing —
and the kernel drops replies from anyone but the chosen backend. An ICMP port
unreachable surfaces as `ECONNREFUSED` on that socket, on whichever operation
the kernel reports it to first. On the return receive it is reported to the
health machinery and ends the flow
(`zl4_udp_receive_errors{direction="down",reason="refused"}`). On a send to
the backend it fails that one datagram
(`zl4_udp_failed{direction="up",reason="socket"}`) and nothing else: the
backend is not blamed and the flow keeps its binding until a later refusal
reaches its receive or it idles out.

Replies leave on the listening socket, from the listener's port. A bound
listener keeps send-with-address (`SEND`), with no `msghdr` round trip.
A wildcard listener names the eligible unicast source with `SENDMSG`. The
worker uses ring I/O only. For wildcard UDP only, the file is blocking so a
kernel worker can wait for send space: nonblocking `SENDMSG` lost replies
under pressure on Linux 6.12.115. There is no kernel-version switch, retry
queue or ordering guarantee. A successful local send is not proof of receipt;
stopping the proxy can still cut off pending replies.

**What arrives before a flow's first request is not a reply.** The kernel gives
a new upstream socket its port before it connects it, and delivers to that port
from then on: whatever anyone sends in between, and what the backend still
sends to whoever had the port before. So the first request goes to the kernel
with a look at the socket right in front of it. A datagram found there, or
received before the request was sent, is dropped, counted in
`zl4_udp_rejected{direction="down",reason="early"}`, and ends the flow, since
more may be waiting that nothing could tell from a reply. A look the kernel
could not make ends the flow too: what it would have found is unknown. That is
an I/O error (`zl4_io_errors`, `zl4_udp_receive_errors{direction="down"}`), not
an early datagram. The request may still
reach the backend; it is not replayed, and its reply is lost as a UDP reply can
be. The client's next datagram opens a flow on a new socket. The two steps are
queued side by side and as a rule run in one system call; a kernel short of
memory for the second can leave it to the worker's next one. What reaches the socket after the look is
still taken for a reply: a datagram that lands between the two; one that the
kernel was already delivering, on another CPU, when the socket was connected
(seen only with a third program flooding the very port being opened); and a
late one to the port's earlier user that arrives after the request, which
nothing on the socket can tell apart.

This is a limit, not a guarantee. The sender of the second kind needs no
forged address: when the kernel took its datagram the socket had no peer yet.
A third program that did nothing but send to the only free port got at most
one datagram in 200 flows through to a client as a reply (Linux 6.12.115 and
6.18.68, loopback); plain sockets that make the same calls met one in up to 5
flows in 100, and the acceptance test allows zl4 1 in 40. Where a client must
not act on such a datagram, its protocol has to recognise its own replies, as
DNS does by transaction ID and QUIC by connection ID.

**A source port carries another flow only once it has been silent for
`udp_reuse_after`** (#187). A backend's datagram names two addresses and two
ports, and nothing else: once the port of a flow that ended carries another
flow to the same backend, a late reply to the first client is delivered to the
second, and nothing zl4 sees could prevent it. So when a flow ends, its socket
is kept: still bound and connected, so that nobody else is given the port, and
with the smallest receive buffer. It is closed once no datagram has been seen
on it, in either direction, for `udp_reuse_after`. One that arrives meanwhile
is dropped and starts the rest again (`zl4_udp_ports_rested_again`). The time
counts from the last datagram, not from the end of the flow, so a flow that
ended because it was idle that long gives its port back at once.

* Default: the longest `idle_timeout` of a UDP listener, the silence after
  which zl4 already calls a flow over; at least 5 s, and 60 s if no listener
  ends flows that way. It may be set from 1 s to 24 h. 0 is refused.
* What it costs is new flows a second: automatic ports / the longer of
  `udp_reuse_after` and `idle_timeout`, over all listeners and backends of a
  local address, 470 a second for 28,232 ports and 60 s. The start prints the
  figure. A resting port also costs a descriptor and 2 to 3 kB of kernel
  memory, and until it is looked at what reached it: a datagram of any size is
  still taken, so up to 61 kB more. A worker opens no flow while its resting
  ports have its even share of half the descriptor limit; flows already open
  can take them above that when they end.
* When no port is left that has rested, a new flow is refused and a move
  deferred, counted under `reuse_distance` and blamed on no backend. No port
  is given out early. A flow turns down at most sixteen ports that an earlier
  run used too recently, and is then refused although another may have rested;
  those sixteen are not offered again, so the next flows get further.
* A resting port is no session: it is not in `zl4_udp_sessions_*`, holds no
  slot and no flow credit, and neither a drain nor a stop waits for it.
* The next run keeps the rule. The last use of each port is kept in shared
  memory, a file of 1 MB named after the user and the network namespace in
  `udp_reuse_dir` (`/dev/shm`; any directory on tmpfs), which survives the
  process however it ends. The next run serves new flows at once and turns
  down only the ports still too young. An orderly end looks at each resting
  port once more, so a datagram that came until then counts. After a kill, or
  a stop cut at its deadline, nobody can say what came last: a port that was
  in use, resting, or taken for a flow not yet open then rests anew, from the moment the next run finds it; if
  that was every port, new flows wait as long. If the file cannot be had or
  trusted (another owner or mode, not on tmpfs, not this version's, left empty
  or half written), no new UDP flow is opened until `udp_reuse_after` past the
  start, and the start says so. A run that has no file leaves no record either:
  the next one, if it has a file again, does not know what that run used. Runs
  side by side share the file.
* Do not delete the file: the next run would take every port for one never
  used. systemd-logind does that to an ordinary user's files in `/dev/shm` when
  the user's last session ends, unless its `RemoveIPC` is `no`. Run zl4 as a
  system user, or set `udp_reuse_dir` to a directory on tmpfs that nothing cleans.

Why the sockets are held and no port is chosen: the kernel is the only one who
knows which ports other programs, other workers and
`net.ipv4.ip_local_reserved_ports` have taken. As long as it does the choosing,
a port that is held is a port nobody gets, with no lock between the workers,
and a flow is refused only when the kernel really has none. (Where the kernel
is slow to find one a flow first tries a port by itself, below. It asks the
kernel for that port, and gets it only if nobody has it.) Choosing the port
unused the longest would need only a table, but would find a last free port by
up to 28,232 binds, and a closed port cannot tell that a late reply came for
it. Of two ways to keep a held socket from filling up, a filter that drops
everything cost 20 to 60 us and 6.4 kB more per flow, the smallest receive
buffer 1 us and nothing.

What this does not cover:

* **The moment between the last look at a resting socket and its close.** They
  are two steps of one thread, which can be held up between them. A datagram
  that lands there is dropped and starts no rest.
* **A kill between the choice of a port, inside `connect` or by the bind right
  before it, and the store right after it that marks the port in use; a `connect` that fails after
  the kernel has chosen one, for want of a route say; and a datagram that lands
  on a port nobody holds.** What reaches the port then is seen by no one, neither
  zl4 nor the next run.
* **A reply later than `udp_reuse_after`.** After that much silence the port
  may be another client's, and a datagram the backend then sends for the first
  one is delivered to the second. The rule makes that rarer the longer the
  time; it cannot rule it out. Where it must not happen, the protocol has to
  recognise its own replies, as DNS does by transaction ID and QUIC by
  connection ID.
* **Other programs.** A port another program used until a moment ago can be
  given to a zl4 flow, and one that zl4 let go to another program. A zl4 run
  of another user, with another `udp_reuse_dir` or `/dev/shm` (another
  container on the host's network, say), or from before a reboot, is another
  program in this sense. So is one in a time namespace with another boot clock:
  the times in the file are by that clock.
* **Address translation behind zl4.** A NAT between zl4 and the backend has
  ports of its own and reuses them by its own rule (RFC 6888 asks 120 s of a
  carrier's).

**New flows wait for ports; established ones do not wait for new flows.** The
kernel picks a new upstream socket's port by searching its table of bound
sockets inside the worker's own `connect`. With most of the automatic range
free that takes under a microsecond, with one port in a hundred left tens of
them, and to find that none is left 1 to 3 ms on a range of 28,232 ports. Asked
once per refused datagram, 400 new flows a second were enough to stop every
flow the worker had. So after a search that found no port the worker refuses
new UDP flows of that address family itself for eight times as long as the
search took (at most 64 ms), then asks again; for a second after that, searches
that do find a port but take over 20 us are held to a quarter of the worker's
time in the same way. A
port freed by anyone goes to the first flow that comes after the rest. Such a
refusal is counted like the kernel's own, once, under `source`, or under
`reuse_distance` while ports of ended flows rest. A new flow can
therefore be refused although a port is free, but only within a second of the
kernel finding none; the ports still come into use, because searches get
shorter as free ports collect. Until the kernel first finds none, every flow
is asked for, whatever its search costs.

A search that finds a port can be long too, where few are left and those are
neighbours: the kernel walks the ports from a random place on, so it goes a long
way to such a block. With 300 ports of 28,232 left in one block it takes 0.4 ms
in the median and up to 4 ms (Linux 6.18.68, sockets alone), and new flows that
all got a port stopped the established flows of a slow machine. So after such a
search of over 20 us the next new UDP flow of that address family tries the port
behind the one it found, by binding it, and the next flow the one behind that:
a block is opened with a few searches. A guess that is wrong costs a failed
system call, and then the kernel is asked as it would have been; no flow is
refused for it. A port that zl4 knows to be too young is not guessed. After 32
right ones the kernel is asked all the same. If it finds a port at once there
are ports to spare and the guesses end; if its search is long again they go on
where they were.

* While the kernel's searches are long, that is while ports are scarce or the
  machine stalls, whoever sees one new flow's source port can foresee those of
  the flows after it, but for the one in 33 that the kernel is asked for, for as
  long as that lasts. The 32 only bounds how long it goes on once there are ports
  to spare. With every port free, 0.2 to 14% of 6,000 flows had the port behind
  the last flow's (eight runs, 400 or 3,000 new flows a second that end after
  100 ms, one worker, Linux 6.12.115 and 6.18.68, a host busy with other work).
* A guessed port is open to anyone for one system call longer before it is
  connected. What the worker finds on the socket right before the first request
  ends the flow as early (above). A datagram that the kernel is still delivering
  then, on another CPU, can pass for a reply, as it can without a guess (above).
  Under a program that sent to all of 20 automatic ports all the time (Linux
  6.12.115, loopback), 17, 31 and 51% of 193 to 275 new flows a run ended as
  early, and 10 and 11% of 182 and 183 without guesses; no stray reached a
  client there.
* Guesses stay within `net.ipv4.ip_local_port_range` and off
  `net.ipv4.ip_local_reserved_ports` as both were when zl4 started. After you
  reserve a port or narrow the range, restart it: until then a guess can still
  take such a port. Ports that you add are the kernel's to give. If either cannot
  be read, the start says so and nothing is guessed.

So a limit remains, but a lower one. With that block left a new flow takes 0.11
to 0.12 ms of the worker's CPU time, and took 0.76 to 0.80 ms before; with 300
free ports scattered over the range 0.09 to 0.11 ms, and with ports to spare 0.05
to 0.06 ms, as before (250 flows alone at 400 a second, medians of ten runs on
each of Linux 6.12.115 and 6.18.68, arm64, loopback).

An established flow with one exchange outstanding, on a worker with a quarter of
a core (a cgroup's quota), kept this share of its rate while new flows were
offered for 2 s, four rounds on each of the two kernels. The flows end after
100 ms, and 300 neighbouring ports are free at first, but for the last column:

| `udp_reuse_after`, new flows a second | Before | Now | Now, every port free, at 60 s |
|---|---|---|---|
| 60 s; 400: of 760 flows 300 get a port and 460 are refused | 0.42 to 0.57 | 0.67 to 0.78 | 0.87 to 1.03 |
| 1 s; 400, 1,600 and 6,400: about 600 get one, and 400 to 520 did before | 0.28 to 0.59 | 0.56 to 0.87 | 0.60 to 1.03 |

On a host busy with other work the same was 0.04 to 0.62 and 0.15 to 0.55
before. With guesses it was 0.54 to 0.99 and 0.31 to 1.33, two steps of 24 under
half, both with 1,600 new flows a second at 1 s; that was a build whose rests
were charged for the search alone, where they now count the flow's socket as
well. At 1 s the 300 ports come back all the time, and what the worker spends on
searches that fail, or that find one after a failure, is bounded by the rests
above: a ninth and a quarter of its time. New flows beyond what the ports carry are refused, as `reuse_distance`.
What helps is room: widen `net.ipv4.ip_local_port_range`. A shorter
`idle_timeout`, and with it `udp_reuse_after`, carries more new flows, at the
price of more searches.

TCP connects have the same search (1.3 to 1.7 ms to find no port on that
range), but their ports are taken per destination, and it is slow long before
the end: the kernel tries every port of one parity first, so with more than
half the range connected to one backend each further connect took 0.3 to
0.6 ms instead of 5 us. zl4 has the kernel search all ports at once
(`IP_LOCAL_PORT_RANGE` 1 to 65535 on each TCP upstream socket, which leaves
the namespace's `ip_local_port_range` in force); a connect then stays near
5 us until the last few hundred ports. What that gives up is the parity the
kernel keeps free for programs that bind port 0. A kernel that refuses the
option is named once, and the search stays as it was. After a connect to a backend
found no port (`EADDRNOTAVAIL`), the worker makes one connect every 25 ms to
the backends in that state, all of them together and each in its turn, until
one finds a port. The time the searches take is not counted in the 25 ms: a
machine slow at them gives them a larger share of its time, but never all. A backend keeps its turn until a client comes for it, so a
busy one that stays without ports does not hold off a quiet one whose ports
are back; quiet ones may then each ask once at the same moment. Connects in between go to another backend or fail as the kernel's refusal
would have made them (`zl4_connect_retried`, `zl4_connect_failed`), and no
backend is penalised. A connect the ring has not taken has not asked, so it
keeps its turn. A backend with ports left is never held for another's.

UDP has no flow control, so the only honest response to a backlog is to drop:
sessions shed datagrams beyond 64 in flight, and the drops are counted.

A datagram is relayed whole or not at all, in both directions, and an empty
datagram is relayed as an empty datagram. UDP keeps message boundaries, so the
first `buffer_size` bytes of a longer datagram are a different message and the
peer cannot tell. One relay buffer holds one datagram:

| Direction | Longest datagram relayed | At the default `buffer_size 32k` |
|---|---|---|
| client to server, bound | `buffer_size` − 44 (receive header and client address) | 32,724 bytes |
| client to server, `0.0.0.0` | `buffer_size` − 72 (also packet info) | 32,696 bytes |
| client to server, `[::]` or `[::ffff:0.0.0.0]` | `buffer_size` − 112 | 32,656 bytes |
| server to client | `buffer_size` | 32,768 bytes |

A longer one is dropped and counted in `zl4_udp_oversized`. zl4 says the two
limits for each UDP listener when it starts, unless `buffer_size` already has
room for the longest datagram there is. `buffer_size 65k` has that room
(65,507 bytes of payload over IPv4, 65,527 over IPv6); it doubles the arena,
so halve `buffers` to keep the memory.

**`proxy_protocol` is refused on a `listen udp` block.** The specification
(2026-04-27 revision) requires the header and the payload in the same
datagram, and a receiver to parse the header in every datagram it gets. zl4
used to send the header once, as a datagram of its own, when the session
opened. dnsdist 2.0.2, told to require the header, answered none of five
queries relayed that way, and answered the same query when header and query
shared a datagram. So zl4 does not start with the setting until it sends the
specified form (#150). For TCP the header names the address the client reached,
wildcard or not, and dnsdist accepts it.

**Wildcard UDP replies use the eligible unicast address reached** (#149,
#186). `0.0.0.0` requires `IP_PKTINFO`. `[::]` (dual-stack) and
`[::ffff:0.0.0.0]` (IPv4 only) also require `IPV6_RECVPKTINFO` and
`IP_FREEBIND`. `-t` reports intent, not acquisition. A refusal fails that
worker's startup, not a silent fallback. With no serving worker startup
fails; an ordinary build can keep already serving workers after a later
failure. Evidence builds require all workers. A datagram missing the required
metadata is dropped and counted. The route selects the outgoing interface,
except that a link-local IPv6 address keeps its scope. Broadcast and multicast
are not unicast sources: where received, replies keep route-selected sources,
and multiple workers may forward the same group traffic (#165).

For routed prefixes, arrange a local route and a usable return route. An IPv4
VIP in a custom routing table alone can fail to send even with freebind;
effective transparent routing is a separate deployment prerequisite where
needed. There is no substitute source. Removing a VIP is not fencing: IPv6
freebind and effective transparent IPv4 can still allow replies from the old
host, and queued replies refresh idle time. Fence old egress or verify
withdrawal before exclusive takeover. This does not establish VRF support
or preserve a translated destination port.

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

### Routing-policy updates (#179)

Opt-in. With `policy_socket <absolute path>` in the configuration, a running
zl4 accepts a routing-policy update for **new assignments** without a restart:

```sh
zl4 -c zl4.conf --update /run/zl4/policy.sock
```

`--update` sends the whole file named by `-c` as one datagram to the running
process and prints its answer: `applied generation=N` (exit 0), `unchanged
generation=N` (exit 0, nothing published), or `rejected generation=N
reason=...` (exit 1, nothing published). Exit 2 says the outcome is not
known to have happened: nothing was submitted (no such socket, its queue is
full: the send never waits), or no answer came within 10 s, which does not
say whether the update was applied. The client
connects to the socket, so only that socket can answer it. `--update`
cannot be combined with `-t`, `-w` or `--evidence-dir` (exit 2, nothing
submitted). `-t` alone checks a file's static validity, the plan; it does
not ask a running zl4 and does not say whether the file differs from the
running plan only in what may change live.

What may change live, the supported subset, is a server's `weight` and
`assign` (`assign=off`: the server takes no new assignments; its existing
flows and its health checks go on). Everything else is the serving group's
shape and is rejected, naming the first difference: listeners and their
addresses, the server list (addresses, `check=` addresses, count and
order), `balance`, workers, cells, timers, health settings, socket options,
`stats`, `log` and `policy_socket` itself. Those need a restart, and a
restart is not hitless: established TCP connections end and UDP clients get
new upstream sockets. Comments and blank lines are not differences.

Four things are apart, and none implies the next (#178):

* **Application**: the generation is published; new assignments use it
  from that store on. It happens before anything is said about it.
* **Acknowledgement**: the answer `--update` prints. It is sent right
  after the publication and before the log line, and neither waits for a
  reader of zl4's stderr. A lost or late answer (exit 2) is not a failed
  update: the generation may already serve.
* **Current observable state**: what this process serves now, read
  independently of the answer: `zl4_policy_generation` and
  `zl4_policy_updates` on the stats endpoint, and the backends new
  connections reach. After exit 2, read these before deciding anything;
  do not resubmit blindly, and do not take the log as proof, since its
  lines are written only as far as a reader takes them (see Activation).
  A generation is a count of this process's publications, not the policy's
  identity: it never proves, by itself, that the policy you want is the
  one serving, nor which request published it. Compare the routes new
  connections take with the ones the desired file asks for.
* **Restart**: a generation is this process's counter, starting at 1. It
  is not stored, and a restarted zl4 serves the file it was started with
  at generation 1, whatever the previous run had applied. Generation 2 of
  one run and generation 2 of the next need not route alike. Keeping the
  desired file, and re-applying it after a restart, is the deployer's.

What an update does and does not do:

* It is staged in full first: the file is parsed and compiled with the same
  plan constructor a start uses (`-t` refuses what an update refuses), then
  compared with the running plan. A file that does not parse, a plan that
  is refused, an unsupported difference anywhere or an update larger than
  64 KiB publishes nothing; no listener gets part of a rejected update.
* An applied update is one generation for the whole plan. The policy has
  two slots allocated at the start: the update is written into the inactive
  one in full, then published by a single store, so every listener moves at
  the same instant, before the answer is sent. A worker copies the active
  slot when it next assigns and never waits for the writer. The writer never
  writes a slot a worker is still counted in: if one is (a worker paused
  mid-copy), the update is retried within a 20 ms retry budget (a budget,
  not a promised end-to-end time) and then rejected (`generation N still
  has K borrowers ... submit again once it is released`, K being the count
  the refusal saw; exit 1, counted as `busy`), nothing published. Once the
  last borrower settles the slot is reclaimed and the same update applies.
* Selection state is per worker: each keeps its own round-robin credits
  and hash table, and the other balance modes keep no sequence. A worker
  rebuilds its state for a listener only when the listener's effective
  assignment input changes: the candidates (the assignable servers that
  are UP or, while it fails open, every assignable server at its weight,
  DOWN ones included), their weights and whether it fails open. A health
  transition or an update that leaves that input as it was leaves the
  state as it was: a listener the update does not change, a new weight
  for a server that is DOWN and not a candidate, an `assign=off`
  server's weight or health. A weight published for such a server is
  kept and is used once it is a candidate. When the input changes, the
  worker zeroes its credits and computes its table from the new input
  (hash keys and weights as before); a change of ratio, or 2:1 to 4:2,
  carries no position across. None of this says which backend the next
  connection reaches: with several workers each has its own position,
  and a ratio holds only over whole cycles of one worker's sequence.
* Existing flows keep their backend. An established TCP connection stays on
  its backend in both directions, and a UDP flow keeps its upstream binding
  and tuple until it idles out (pinned, as for health). An identical update
  changes nothing. An update is not a drain, a termination, a migration or
  a rollback of admitted cohorts: excluding a backend with `assign=off` only
  stops new assignments to it, and the flows it already has need it to stay
  up.
* Rollback (#180) is an update back to the earlier policy, a new
  generation: A (1) -> B (2) -> A (3). It changes new assignments only.
  Three cohorts then coexist: flows admitted under A and under the
  rollback use A's backends, and flows admitted under B keep B's backends
  in both directions, so B's backends must stay up until those flows end.
  If a B backend goes away after the rollback, its flows are not
  recovered or moved: a TCP connection ends as the backend ends it, and a
  UDP datagram to it is lost. The flow ends once the backend's
  port-unreachable reaches the flow's receive; a refusal the kernel reports
  to a send instead only fails that datagram and the flow stays (see
  [UDP](#udp)), so it can take more than one datagram, or the idle
  timeout, to end it. Once it has ended, the client's next datagram is a
  new flow: a new assignment by the current policy, opened as any new flow is. Its
  upstream socket is new; its source port is whatever the kernel assigns
  and may or may not differ. The lost datagram is not replayed, and
  nothing is counted as moved (`zl4_udp_sessions_moved`).
* At most two generations exist: the active one and the one it replaced,
  retained only while a borrower is still counted in it: a worker copying
  its weights, or a `/metrics` scrape or fail-open look copying one
  listener's weights. Flows hold their server, never a generation, so long-lived
  flows and a full cohort neither retain a generation nor block a
  rollback. `/metrics` states it: `zl4_policy_generation`,
  `zl4_policy_borrowers{generation="active|retiring"}` (counted between two
  equal reads of the generation, or left out with a comment saying it
  could not be attributed) and
  `zl4_policy_updates{outcome="applied|unchanged|rejected|busy"}`, where
  applied is the generation's own (generation - 1).
* The listening sockets, the workers, the claim, the signals and the stop
  are untouched; SIGHUP keeps its default action (it ends the process).
* Health and policy are separate. A check result moves only its own
  server's UP/DOWN state, and the server list cannot change live, so a
  check issued before an update and settled after it is still about the
  server it was sent to. It cannot make a server the policy excludes
  eligible or change another server's eligibility. When every assignable
  server is DOWN, selection fails open to the assignable servers only.
  Fail-open is decided by the published policy and health together, so an
  update alone can start or end it (excluding the only UP server, or
  assigning one). A worker applies a generation when it next assigns.
  The log says when fail-open starts and ends as seen by a look: one
  coherent reading of one generation and every server's health, taken by
  whichever thread changed an input, which does not wait for another
  thread already looking, so a line can follow the update's answer. It is
  not a record of every state: a change undone before any look is not
  logged. The looks are bounded; a change still unsettled after them is
  left marked and looked at again each time the main thread wakes, with
  or without a later input. The main thread wakes at least every 200 ms
  (its poll's timeout), more often on a signal or an update. That is how
  often it looks, not a bound on when the change settles: a look that
  overlaps another health transition leaves it marked for the next wake.
* Memory is fixed: one 64 KiB receive buffer, two policy slots (two bytes
  per server each) and one copy per worker. No earlier generation is
  retained. A candidate is parsed on its own pages, returned when it is
  applied or rejected. Parsing a candidate never changes the process's log
  level; `log` is applied at the start only.

The socket is created with mode 0600 (set before it is bound, so the path
is never more open) when the run is staged; its directory must belong to
the user zl4 runs as, or root, and be writable by nobody else, or the start
is refused before serving, as it is when the socket cannot be bound. A file already at the path
refuses the start: zl4 never removes a file it did not create, so remove a
socket left by a killed run before starting. The run removes its own socket
when it exits. Anyone who can write to the socket can change routing, so
that directory is the access control. The main thread reads at
most four updates between its 200 ms stop-signal polls, signals first.
There is no network management endpoint; the answer, the log line
(`policy update: ...`) and `/metrics` (when `stats` is configured) state
the generation. `-Dpolicy-hold-test` builds a labelled test adapter (named
by `-V`, never a release) in which a worker keeps its borrow while
`<policy_socket>.hold` exists, so a test can hold a generation.

### Health checking

One thread probes every backend, many at once over a single poll set, so a
group of dead backends costs one timeout, not N. Rise and fall thresholds are
configurable. Workers notice through one atomic version counter and rebuild
their local view lazily.

Every checked backend has its own turn, due `health_interval` after its
previous one began. Due backends go oldest first, by when a check last left
this host for them, so neither their position in the configuration nor a
slow listener decides who is checked. At most 256 checks are in flight across
all listeners. Each funded pool below takes its requested slots out of that
cap; unfunded listeners share the remainder. With N checked backends on H
listeners sharing C fully acquired slots (C = 256 if none are funded), each
listener keeps one for itself, and a due check starts within
ceil(N / (C - H + 1)) x the longest `health_timeout`, plus the checker's
50 ms tick. That bound is conditional, not a guarantee: it holds while this
host can issue checks, the checker thread runs, and issuing and settling
checks take next to no time. One pass of the checker starts checks for at
most one tick and then looks at those in flight, so slow `socket` or
`connect` calls, or a paused or starved checker, stretch it by that time.
`zl4_health_turn_wait_max_ms` reports what was actually waited. An unfunded check that
settles closes its socket at once; one that is not answered in time is
closed at its deadline, so a late answer cannot count for it or for the next
check. A stop interrupts the sweep within a tick: no check starts after
`shutting down`, and checks in flight, even one the checker has just seen
settle, are closed without a result.

A check counts by when the backend answered, not by when the checker looked.
Its deadline runs from when its connect was actually issued. A check the
checker sees answered by its deadline is a pass. When a paused or starved
checker looks only after the deadline, the kernel's `TCP_INFO` decides: a
handshake it places by the deadline is a pass, and one it places after the
deadline is a fail even if the checker sees it at once. The kernel's time is
that of the last ACK the probe received, so it dates the handshake only
while the SYN-ACK is the one segment received. If the backend sent something
after the handshake (a banner, say), or the kernel gives no time, the late
look cannot tell, and the check is an unknown (`local_other`), never a fail;
the log names the deadline it missed. A check still pending at its deadline
is looked at once more before it fails, so a poll that ran just before the
deadline cannot fail a handshake that beat it. A pass is dated by the
earliest its handshake can have been, so its age errs long rather than
short, and a failed check by the deadline it missed. The kernel's time is taken to be
within 22 ms of the checker's clock (two 10 ms jiffies and rounding;
`CONFIG_HZ` of 100 or more). Measured: within 1 ms on Linux 6.18 at
`HZ=1000`, and within 4 ms on 6.12 at `HZ=250`.

Passive health runs alongside: a run of connect failures ejects a backend
without waiting for the active checker. A connect this host could not issue
(no source port, no socket memory) is retried on another backend but is not
counted against the one it was meant for.

A check has three outcomes. It passes when the TCP handshake completes in
time, and fails when the backend refuses, the network reports it unreachable,
or nothing answers within `health_timeout`. When this host cannot issue the
check at all (no descriptor, no automatic source port, no socket memory, or
this host's own policy refuses its socket or connect) the
outcome is unknown: it moves neither the rise nor the fall count, leaves the
backend UP or DOWN as it was, and does not refresh the time of the last real
result. The log says once per episode which check was not issued and why.
An issued check whose answer this host could not read (its socket error
could not be read, or a late look could not date it) is an unknown of the
same kind, counted as `local_other` and logged every time.
A connect refused at once with EPERM or EACCES comes only from this host:
a seccomp filter, an LSM, a cgroup's connect hook, a netfilter rule that
refuses the SYN or a `prohibit` route. It is an unknown, `denied`, and so is
EPERM as a connect's completed error. Any other errno a connect returns at
once that is not the network's answer (refused, network or host
unreachable, timed out, reset, host or network down) is `local_other`. A
connect that completes with EACCES stays a fail: that is also how an
ICMPv6 "administratively prohibited" from any router on the way arrives,
and the checker cannot tell the two apart.
An unfunded check refused a descriptor or socket memory waits if another
unfunded check is in flight; otherwise its turn is an unknown. A funded
check returns its socket to its own pool, not to this queue. An unfunded
waiter cannot delay checks that already hold their descriptors.

A backend's last real result is **stale** once it is older than
`2 x health_interval + health_timeout`, one missed round. Staleness is
reported, in the log and on `/metrics`, and changes nothing else. The health
series on `/metrics`, labelled by listener (`proto/address`) and the server's
index in it:

| Series | Meaning |
|---|---|
| `zl4_backend_up` | 1 while health says the backend is UP, whether or not the policy assigns it new work |
| `zl4_backend_eligible` | 1 if the backend takes new assignments in this scrape's view of its listener: assignable under the view's policy generation and UP, or assignable while the listener fails open (#179). Not a record of which backend past connections reached |
| `zl4_health_last_result` | `result` of the last real check (`pass`, `fail` or `none`), its `transport` and `target`. The check is a TCP connect, so `transport` is `tcp` on every listener: on a UDP listener it says nothing about a UDP response |
| `zl4_health_last_result_age_ms` | age of that result; absent while there is none |
| `zl4_health_stale` | 1 once that result is older than the bound |
| `zl4_health_unavailable` | `reason` the latest check was not issued (`descriptor`, `source_port`, `send_resource`, `local_other`, `denied`), or `none` |
| `zl4_health_checks` | counters by `outcome`: `pass`, `fail`, `unknown` |
| `zl4_health_unissued` | the unknowns by `reason` |
| `zl4_health_late_turns` | turns that began more than one `health_interval` after they fell due: a round missed while waiting for a slot or a resource |
| `zl4_listener_fail_open` | 1 if every backend the view's generation assigns is DOWN in the same view, so new work falls back to those backends at their weights; an `assign=off` backend that is UP does not prevent it |
| `zl4_health_in_flight` | per listener: checks in flight |
| `zl4_health_waiting` | per listener: backends due and not yet started |
| `zl4_health_oldest_wait_ms` | per listener: how long the oldest of those has waited |
| `zl4_health_turn_wait_max_ms` | per listener: the longest any turn has waited since start |

If every assignable backend is down the selector fails open to them rather
than blackholing, and lets the connect attempt decide. This matches haproxy
and nginx. Entering and leaving fail-open is logged, whether a health
transition or a policy update caused it, as the bounded looks after a
change see it (see [Routing-policy updates](#routing-policy-updates-179)): a
change undone before any look is not logged. One scrape takes one view per
listener (one policy generation, health read while no transition was in
progress) for `zl4_backend_up`, `zl4_backend_eligible` and
`zl4_listener_fail_open`; if health or the policy moved during every one of a few
looks, health is rendered live and the other two are left out with a
comment saying so.

#### Control capacity for checks (#171)

Checks share the process's descriptors and the network namespace's automatic
source ports with everything else. When UDP flows hold every descriptor zl4
may open, or another program holds every free port, a check cannot be issued
and its backend's evidence goes stale (above). A cell can fund its checks
instead:

```
cell dns {
  protect control
  min_checks 2      # checks in flight at once, per address family
}
listen udp 0.0.0.0:53 { cell dns  health on  server 10.0.0.1:53  server 10.0.0.2:53 }
```

`min_checks N` is the cell's Control minimum. Once every listener and the
stats endpoint are bound, and before any worker serves, zl4 acquires N
**check slots** per address family the cell's checks use. The plan's own
ports go first: the kernel hands a slot only a port no socket holds, so a
slot never takes a port a listener or the stats endpoint binds, even when
that port lies in the automatic range. A slot
is one TCP socket held for the whole run and bound by number to a free
automatic source port: one descriptor and one port that only this cell's
checks use. Data that later fills the descriptor table cannot take the
descriptor, and neither another program's `connect` nor its `bind` (with
or without `SO_REUSEADDR`) can take the port. A funded check connects from a
free slot and, when it settles, returns it with `connect(AF_UNSPEC)`: the
connection ends with a reset, which leaves no `TIME_WAIT` on the held port,
and the socket, descriptor and port stay held for the next check. A late
answer meets a socket that no longer expects it and is reset by the kernel.

The plan refuses `min_checks` without `protect control`, in a cell with no
`health on` listener, smaller than the cell's checked listeners (each keeps
one of its slots, as each listener keeps one check above), or larger, with
every unfunded checked listener's own check, than the 256 checks in flight.
`protect control` alone funds nothing. There is no default and no spare:
a cell without `min_checks` checks exactly as before.

What is held is what was acquired, not what was asked for. At the start, and
whenever it changes, the log says how many of the requested slots the cell
holds, on which ports, and why the rest are not held (`no descriptor`, `no
source port`, ...). zl4 asks again every 50 ms. While a funded cell holds
no slot its checks are not issued: each turn is an unknown with that reason,
and its backends go stale, never pass or fail. With fewer slots than
requested, or more due backends than slots, a due check waits for a free
slot, oldest first. At stop every slot is returned and closed, and the log
gives the cell's `granted` and `returned` checks, which must be equal.

| Series | Meaning |
|---|---|
| `zl4_control_slots` | per cell and `family`: `state` `requested`, `acquired`, `in_use` |
| `zl4_control_unavailable` | `reason` the slots not held are not (`none` when all are) |
| `zl4_control_granted` | checks started on a held slot |
| `zl4_control_returned` | slots given back; `granted - returned` is `in_use` |
| `zl4_control_acquire_refused` | attempts to hold a slot refused, by `reason` |

A slot does not cover the network's own capacity, kernel memory for the
connection (`ENOBUFS` still makes a check unknown), or a lost reset, which
can cost the next check on that tuple a SYN retransmission. The `/metrics`
endpoint is not funded: while data holds every descriptor it cannot accept a
scrape. The scrape waits in the endpoint's listen queue; the endpoint asks
again after pauses of 10 ms doubling to 500 ms rather than spinning, logs
once that accepts are refused and once when they work again, and answers a
queued scrape at most one pause after a descriptor is free. A stop is seen
within 50 ms of a pause.

The endpoint answers one client at a time. It waits up to 2 s for a
client's request (one that sends nothing still gets the document), then
gives the whole answer one 2 s budget, by the monotonic clock, however
slowly the client reads; partial writes do not renew it. Waits use poll(2)
on a nonblocking socket, which needs no socket option the kernel could
refuse, in slices of at most 200 ms; the stop flag is checked between
slices and before every write, and once the stats thread sees it, it drops
the client. That bounds the stats thread's own wait after a stop, not how
soon the thread is scheduled or the process exits. A
client's silence or departure is not logged; a scrape zl4 itself fails to
answer (a failed poll, read or write) is logged as an error once, and again
when a scrape is answered.

#### Recovery capacity for replacements (#173)

**This build refuses `min_moves`.** It moves no flow: `recovery pinned` is the
only recovery policy, so capacity held for moves would cost what it holds and
serve nothing. A configuration that names it is refused with exit status 2,
like `recovery move`. What follows is in the source for the build that has
something to move flows; it is judged on #172's labelled movement test
adapter, which is no product.

Moving a UDP flow to another backend takes a replacement binding (#172): a
session slot on the flow's worker, a descriptor, an automatic source port,
submission room and, in an enforced cell, a flow credit. New flows, checks in
flight and other programs take the same things: with one free port, a UDP
check in flight is enough to refuse the replacement. A cell funds its
replacements with `protect recovery` and `min_moves N`. Then, after the
listeners, the stats endpoint and any Control slots are held and before any
worker serves, zl4 acquires N **reservations** on each worker. A reservation
is a session slot off that worker's free list, a UDP socket bound to its own
automatic source port for each address family of the cell's servers, four
submission entries that ordinary work leaves free and, in an enforced cell,
one of its `max_flows` credits.

A replacement in the cell connects a reservation's socket to the new backend
and commits into its slot. It never takes what new flows use: with no whole
reservation on its worker it is deferred
(`zl4_udp_moves_refused{reason="recovery"}`) and the flow keeps its binding.
A reservation stays outstanding until the old binding has retired (its last
completion), which gives its slot and credit back, and that binding's source
port has rested (`udp_reuse_after`). Only then is a new socket bound: taken
earlier, each move would cost the others one more port. So `min_moves` is the
number of moves a worker can make in that time. A replacement on a reservation
is not held back while other ports rest: neither the worker's share of resting
ports nor the cell's `max_source_ports` refuses it. The cell's limit counts the
reservations' ports from the start instead, held yet or not, and its new flows
leave them. A held socket drops every datagram that
reaches it until a replacement is committed on it, and one whose replacement
was refused after touching it is closed and never used again. How
reservations meet the port-search rest, datagrams before the first request,
refused submissions and a stop is written at the top of `src/recovery.zig`.

What is held is what was acquired. The log says at the start, and whenever it
changes, how many reservations each worker holds and why the rest are not
whole; zl4 asks again on the worker's tick, at most every 50 ms. The series
exist only where a cell funds replacements:

| Series | Meaning |
|---|---|
| `zl4_recovery_reservations` | per cell, over the workers: `state` `requested`, `held` (whole and free), `outstanding` |
| `zl4_recovery_unavailable` | `reason` a reservation is not whole (`none` when all are) |
| `zl4_recovery_granted` | replacements committed on a reservation |
| `zl4_recovery_returned` | reservations given back when the retired binding was freed; `granted - returned` is `outstanding` |
| `zl4_recovery_acquire_refused` | attempts to acquire a part refused, by `reason` |

A reservation does not cover relay buffers for the return receive (a
replacement is still deferred `buffers` while every buffer is held; an
enforced cell's `min_buffers` reserves those), the backend's answer, kernel
socket memory, or a submission queue the kernel will not drain beyond the
kept entries.

### Timers

A lazy hashed timing wheel. Objects are inserted once and only touched again
when their slot fires, so per-packet activity costs a single timestamp store
rather than a list re-link. On expiry the owner compares the timestamp against
the deadline and either reaps the object or re-arms it.

Entries are doubly linked so an object that dies early can leave the wheel in
O(1) — a pooled index must never be recycled while a stale wheel link still
points at it.

### Graceful shutdown

On `SIGTERM`/`SIGINT`/`SIGQUIT` (read through a `signalfd` by the main thread,
the only one that acts on it; the others let the signal in only to start the
stop's deadline, below, and pass it on):

1. Listening sockets are shut down at once, and closed as soon as the ring has
   taken what was queued on them. New connections are refused
   immediately; pending SYNs are handed to the rest of the reuseport group
   rather than reset.
2. Established TCP connections keep running until they finish.
3. Anything still alive after `drain_timeout` is ended, reset if it still has
   bytes to pass on (see "How a relay ends"). What peers had sent by then is
   read, and passed on as far as its peer takes it, before that is judged,
   however long zl4 itself was held up. The worker does this at the deadline
   itself, under load up to 100 ms later (see "Idle timeouts"): a draining
   worker's wait ends by its drain deadline and by the bound in step 4,
   whatever `tick` is, so a `tick` longer than the grace does not push the
   close onto the lap that gives up. A deadline that has
   already passed when the worker waits (a zero `drain_timeout`, or a lap
   that ran late) ends the wait at once.
4. A worker releases its memory only once every operation it gave the kernel
   has posted its final completion: connections and sessions, and also each
   listener's accept or receive, the wake read, every cancel and connect
   deadline, and last its own tick. A cancel's completion is not its
   target's. A cancel the ring refused is asked for again on the drain's
   next lap, which then comes within a millisecond, not at the next tick.
   A worker still waiting 2 s after it closed what was left at the drain
   deadline gives up, however late it came to that: it keeps its memory, and
   the process exits 1 (`fatal: WorkerUnsettled`) instead of reporting a clean
   stop (#189). If every enter of the ring fails, it gives up 2 s after the
   deadline (`EBUSY`, `EINTR`), or after 65 of them (any other error, `fatal:
   WorkerRingUnusable`).
   This grace is worker-local: the worker checks it only when it observes
   the stop and returns from its own system calls. A worker blocked inside
   one never reaches it; what bounds the process then is `stop_timeout`,
   below. The 2 s value is a candidate awaiting owner review, not a settled
   policy.

**`stop_timeout`** bounds the whole stop (#191): the time from the first stop
request, a signal or a failure inside zl4 such as an unusable ring, to the end
of the process, whatever zl4's own threads do. It covers the drain, the grace,
the health and stats threads, and a stop that arrives while the start is still
staging its workers. The default is `drain_timeout` + 5 s: it cuts only what is
already past the drain and the 2 s grace. The plan refuses a `stop_timeout`
that does not leave 500 ms past `drain_timeout`, for `-t` and a start alike.

Two kernel timers hold it, armed together by whichever thread first sees the
request, once: a later signal neither shortens nor extends the stop.

- 250 ms before `stop_timeout`, main, wherever it waits, cuts the stop: it
  removes the run's policy socket path, writes one `[error] stop cut at its
  deadline` line and exits with status 3. The line names the thread main waited
  for and the TCP connections, UDP sessions and datagrams still held by the
  workers' last counts. They are lost: connections are closed by the kernel and
  unsent data is dropped. What a peer received is not known to zl4, and a peer
  may read an end of stream after only a part.
- At `stop_timeout` the kernel kills the process (`SIGKILL`, so the wait status
  is signal 9, or 137 from a shell). This is what is left when main itself is
  stopped or asleep in a system call. Nothing is logged after `shutting down`,
  if that, and the policy socket path stays: the next start refuses it until
  someone removes it. The same status is what an operator's `kill -9` or the
  OOM killer leaves.
  As PID 1 of its PID namespace, a container's entry point, zl4 cannot be
  killed from inside: the kernel drops the signal. The timer then sends one
  that any zl4 thread can take, and that thread exits with status 137. This
  covers less than `SIGKILL`: it needs one thread that can run, so with every
  thread stopped or asleep in the kernel the process stays until the container
  runtime kills it from outside. Under an init (`docker run --init`) zl4 is
  not PID 1 and has the full bound.

The end of the process is not proof of a delivery or of a free port (see
`start_wait` in *Build*). Nor can anything inside a process bound every stop:
if all of its threads were stopped or frozen (`SIGSTOP`, a frozen cgroup)
before the request, none sees it; a thread in uninterruptible sleep dies only
when it wakes; a core dump being written is not covered; and a debugger that
does not reap a thread it traces keeps the process from being reaped. Keep the
service manager's own limit (`TimeoutStopSec=`, 90 s by default) above
`stop_timeout` for those. Where it is shorter, 10 s for `docker stop`, it is
what ends the stop, with signal 9: raise it, or lower `drain_timeout`.

UDP sessions end when the drain begins. Their replies leave on the listening
socket, which step 1 closes, so a session kept open would relay nothing and
only hold the stop until `drain_timeout`. A reply zl4 has already received is
sent first. One the server sends afterwards is not delivered: see ADR-0008.

Once a worker's listeners are withdrawn it logs `worker N: listeners
withdrawn`: the worker has closed its listener descriptors and seen the final
completion of every accept or receive armed on them. This does not say when
the port is free. A submitted UDP reply can still hold the socket, as can
another worker or the supervisor. Check availability with a real replacement
bind (and listen for TCP), not the log line or the pool counts. The endpoint
claim still keeps another zl4 run off that port until this one exits (#175):
restarting zl4 on the same port interrupts the service between the old run's
withdrawal and the new run's start.

### Borrowed listeners

A supervisor can bind and listen on a TCP socket itself and pass it to zl4
with the `sd_listen_fds(3)` protocol: the socket at descriptor 3 (and on),
`LISTEN_FDS` saying how many and `LISTEN_PID` set to zl4's own pid. zl4 then
borrows the listener whose `listen tcp` block names that address: it binds
nothing there, changes none of the socket's options, and its workers take
their own references to it. At a stop each worker cancels its own accept and
closes its own reference, but does not shut the socket down, so the socket
keeps listening for the supervisor. Connections that arrive while no run
accepts wait in its backlog, and the next run the supervisor passes the
socket to accepts them. A connection the old run's accept takes before its
cancel lands is relayed by the old run, as its drain allows. Listeners zl4
binds itself are shut down as above, whoever else holds them.

This is not a live takeover. The borrowing run still holds the port's
endpoint claim, so the next run is refused until the old one has exited, and
connections the old run accepted end with its drain. The start is refused
(exit status 2) before serving any listener if a passed socket is not a
listening TCP stream, matches no `listen tcp` block, or has `IPV6_V6ONLY`
on for `[::]`. This wildcard must accept both IPv4 and IPv6; a specific
IPv6 address such as `[::1]` need not.
zl4 must be able to read the required options, including `SO_PROTOCOL` and
`TCP_NODELAY`, and to mark each passed descriptor close-on-exec
(`fcntl(F_SETFD)`). `nodelay` must agree with the socket's `TCP_NODELAY`.
`defer_accept`, `fastopen`, `rcvbuf`, `sndbuf`, `notsent_lowat`,
`transparent` and `reuseport_steer cpu` are refused. On a refusal zl4 leaves
the inherited sockets untouched. A worker
whose ring becomes unusable cannot cancel its accept: it lets go of
its descriptor, unless an entry its ring never took names it, says so, and
its ring's reference lasts until the process exits.

The `signalfd` is the only way a signal reaches zl4, so zl4 refuses to start
without one: with the signals blocked and nothing reading them, only `SIGKILL`
could end the process, and that drains nothing. A seccomp profile written for
zl4 must allow `signalfd4`, and `poll` or `ppoll`: the start asks the very
poll the wait makes (two descriptors, 200 ms), so a profile that refuses it
refuses the start. That one poll answers at once, so it does not delay the
start. If the poll fails later, while zl4 serves, no stop signal is read until
it works again: the log says so once, with the errno, and once more when it
works again. zl4 keeps serving meanwhile and asks again every 200 ms; it does
not exit on its own for that. A stop asked meanwhile starts no drain, because
main never reads it; another thread sees it, and the run serves on until
`stop_timeout` cuts it (status 3).

### Exit status

| Status | Meaning | A supervisor should |
|---|---|---|
| 0 | Stopped by `SIGTERM`, `SIGINT` or `SIGQUIT`, after the drain above. Also `-t`, `-h` and `-V`. | leave it stopped |
| 1 | The start was refused (kernel, io_uring policy, endpoint claim, a socket still bound after `start_wait`, bind, signals), a worker's ring became unusable while running, or a stop could not show that every kernel operation had finished (`WorkerUnsettled`). The log's `fatal:` line names which. | restart it |
| 2 | The command line or the configuration is wrong, or the inherited sockets (`LISTEN_FDS`) do not match it. | not restart it |
| 3 | A stop had not settled 250 ms before `stop_timeout` and main cut it; the log's `stop cut at its deadline` line says what it waited for and what was held. | treat the stop as failed: work was cut. A new start needs nothing cleaned up |
| signal 9 (137) | Not zl4's own exit, except 137 as PID 1 of a container. After a stop request it is `stop_timeout` ending a process whose main thread could not act; otherwise an operator or the OOM killer. | treat it as failed, and remove the `policy_socket` path, if one is configured, before the next start |

Status 0 after a stop means everything settled: every connection finished or
was closed at `drain_timeout`, which the log counts (`drain deadline reached,
closing N connections`), and every kernel operation posted its completion. It
does not mean every connection finished by itself.

A worker whose ring becomes unusable stops the whole proxy: the other workers
drain as for a signal, and the process then exits 1, not 0. Under systemd that
is `Restart=on-failure` with `RestartPreventExitStatus=2`. If another thread
never returns, `stop_timeout` ends that stop too, with status 3 or signal 9.

### Required facilities at startup (#177)

What the configuration asks for must work before zl4 serves, or the start is
refused with status 1 and an `[error]` line that names the facility and the
errno:

- the stop signals (`signalfd`, and the poll that waits for them) and the
  stop's deadline (`timer_create`, `timer_settime`, `rt_sigaction`,
  `rt_sigpending`, `tgkill`);
- `stats`: its socket and the memory for the largest document it can render,
  had before any worker is staged. A taken, privileged or absent address
  refuses the start; it is never "stats endpoint disabled". Then a test of
  a scrape's client I/O, on two transient descriptors of a private AF_UNIX
  socketpair (never the listener or its queue, and counted nowhere): the
  same wait, request read and answer writes a scrape uses must read back
  the whole test request and deliver the whole test answer within the
  client bound, or the start is refused naming the call, its errno and the
  bytes it moved. Then the listener itself: one poll of it and one
  `accept4` with the flags a scrape's accept uses. Nothing queued (EAGAIN)
  shows the accept works; a client already queued, one that connected
  while the run was staged, is kept and answered once the run serves. An
  accept refused (by a seccomp profile, say) refuses the start, and so
  does one that meets a shortage (EMFILE, ENFILE, ENOBUFS, ENOMEM), said
  as a shortage: an accept that did not work is not verified. These prove
  the calls work when the start asks them, not on a TCP client's socket
  and not later: a refusal first met by a real scrape after activation is
  logged once and outlived, not a refusal;
- `health`: the checker's memory and, for each address family the checks
  use, a TCP socket, a connect on it and its socket error read back, had
  before any worker is staged, and its thread. The connect is to
  AF_UNSPEC: it reaches no address and sends nothing, so it needs no
  backend, and a profile that refuses `socket` or `connect` refuses the
  start, naming the call and errno. A policy that refuses only some
  destinations (a netfilter rule, a cgroup connect hook, a `prohibit`
  route) is not seen here; the checks meet it, each an unknown (`denied`),
  never a fail;
- the stats endpoint's thread;
- the listening sockets' required options: `SO_REUSEADDR` (TCP only: on a UDP
  port it would let any local user bind the port too and receive every
  datagram), `SO_REUSEPORT`,
  dual-stack on IPv6, `freebind`, `transparent` (`IP_TRANSPARENT` needs
  `CAP_NET_ADMIN` or `CAP_NET_RAW` in the network namespace) and wildcard
  UDP's packet info.

A refusal after the workers are staged releases them unserved (see
"Shared-nothing workers"), joins the auxiliary threads and closes what they
had. The auxiliary threads start gated: no probe is sent and no scrape is
answered before activation, which also logs `stats endpoint on`.

Listener tuning is best-effort: `rcvbuf`, `sndbuf`, `nodelay`,
`defer_accept`, `fastopen` and `notsent_lowat`. A refused one is one named
warning, for example ``listen tcp 127.0.0.1:80: `fastopen 16` not applied:
setsockopt TCP_FASTOPEN refused with NOPROTOOPT (errno 92); serving without it
(best-effort tuning)``, and the socket serves without it. A listener's
`rcvbuf`, `sndbuf` and (TCP) `notsent_lowat` are also asked on each flow's
upstream socket, the same way; an adjustment or refusal there is named once
per run, ``upstream sockets: `rcvbuf 3221225472` adjusted: ...``, not once
per flow. So is a refusal of what `nodelay on` and `keepalive on` ask on each
TCP flow's upstream socket, once per kernel option (`TCP_NODELAY`,
`SO_KEEPALIVE`, `TCP_KEEPIDLE`, `TCP_KEEPINTVL`, `TCP_KEEPCNT`), and of the
`IP_LOCAL_PORT_RANGE` every TCP upstream socket asks (see "UDP"), for example
``upstream sockets: `nodelay on` not applied: setsockopt TCP_NODELAY refused
with NOPROTOOPT (errno 92); ...``; the flow goes on without it.
"Once per run" is two process-wide atomic flags per upstream kernel option
in `src/sys.zig`, one for an adjustment and one for a refusal, set by
whichever worker meets the deviation first; ADR-0002 records them.

What #177 does not change: what staging hides. The kernel still completes
TCP handshakes and queues datagrams on a staged listener and on the bound
stats socket before activation; a refused start resets them.

### Activation

Once the workers, the stop signals, health and stats are all staged, one
decision lets them serve (#178). The run ends in one of four ways, each
said apart:

- **Refused before serving**, status 1: a required facility failed, or a
  plan relying on fixed capacity lost a worker. `fatal: <reason>` and
  `start refused before serving`. Nothing was relayed, checked or answered;
  staged workers and auxiliaries are joined and released, and inherited
  listeners are closed by this process, never shut down, so their holder
  keeps serving.
- **Stopped before serving**, status 0: a stop signal arrived while the
  run was staged and was seen by the decision. `stopped before serving: signal N ...`; the same release.
- **Serving**: exactly one receipt, `serving: N/M workers running; health
  checks of K server(s); stats endpoint on http://.../metrics (the address
  bound: for port 0, the port the kernel chose; or no stats
  endpoint); stop signals read through signalfd ...`, logged before any
  worker, check or scrape is let go. A signal after it is a normal stop
  (`shutting down`, drain, status 0).
- **Failed after serving**, status 1: `fatal: <reason>` and `failed after
  serving`, for example a worker's unusable ring.

A stop at any of these points that has not settled in time ends at
`stop_timeout` instead (status 3 or signal 9, above); one cut before serving
says `Nothing was served`.

These receipts are written at every `log` level, `log err` included, and so
are `shutting down`, each worker's `draining`, `listeners withdrawn` and
`drain deadline reached` lines, `stop cut at its deadline`, `start waited`,
`partial start` and a tuning knob refused or adjusted (a `rcvbuf`, `sndbuf` or other request
larger than setsockopt's int is asked as 2147483647 and said so; if the
kernel then refuses it, the line names both the configured value and the
2147483647 refused). Receipts
keep their `[info ]` tag and deviations their `[warn ]` tag.

Which writes can wait for stderr's reader depends on what stderr is,
checked once at the start (`-t`, `-h`, `-V` and `--update` write as before):

* **A pipe** (a FIFO), when `/proc/self/fd/2` can be opened: written
  through a non-blocking description of its own, so no zl4 thread waits
  for the reader.
* **A socket** (for example journald's stream): written with
  `MSG_DONTWAIT`, likewise.
* **A regular file, a terminal, `/dev/null` or any other kind**: written as
  before, blocking. A file has no reader to wait for, but a write can wait
  on its storage; a terminal can stop output (`^S`) and so hold any zl4
  thread, the stop included. Running with a terminal as stderr is not
  covered.
* **A pipe zl4 cannot reopen** (no `/proc`, the reader gone) or **stderr
  whose kind cannot be read** (statx refused): written blocking, and zl4
  says so with a `[warn ]` line at every log level. That case is not
  covered either.

In the covered cases the descriptor's status flags are never changed:
whoever started zl4 shares them. No thread waits for another thread
writing a line either. A thread copies its line, then claims room with a
strong compare-and-swap, at most 1024 attempts (a strong swap fails only
when another thread's claim moved the store's tail first; past that its
line is dropped and counted), and marks it written. The same swap takes
the count of lines dropped since the last claim, so that count is written
in this line's record, ahead of it, even if a later line's writer
finishes first. It then writes kept
lines out only if no other thread is doing so, and otherwise leaves them
to that thread and returns. The thread writing them out writes no further
than the store's end as it was when it began, plus at most one record of
its own for a count no line took, which it adds only where the store's
end still is, and looks again at most eight times for lines marked
meanwhile; it stops at a line another thread has claimed but not yet
marked, and when the reader has no room. So a thread
stopped while it holds a claim or writes lines out (descheduled, traced)
holds back later lines, not threads: they are kept until it runs again
and the main thread's next check, or past the store dropped and counted.
A write interrupted by a signal is retried at most four times, then the
line is kept. A line the reader has no room for is
kept, in order, and goes out with the next line written or the main
thread's next periodic check while the run serves. What is kept is
bounded by a fixed store (currently 256 KiB, not a promised size); past
it, lines are dropped and counted, and a `[warn ] N log line(s) were
dropped here` record takes their place in the order, once per gap: ahead
of the first line kept after them, or on its own once the reader has
taken everything kept. Drops past 65535 in one gap, or of a line whose
writer lost every attempt, are counted aside and go with the next count
written, which can then come after a line kept later than they were
dropped. At
exit zl4 writes only what the reader has room for at that moment and
does not wait. So a stalled reader cannot hold the activation, the stop
or an update's answer, but it does not get the lines it did not read: a
receipt says what happened when it arrives, and its absence proves
nothing. The exit status, the listeners, the peers and the stats endpoint
(`zl4_workers_configured`, `zl4_workers_started` and `zl4_workers_serving`
among them) are the evidence that does not depend on a reader.

The ingress guarantee is zl4's, not the kernel's. Activation gates what
zl4 does: before it, no byte is relayed, no check is sent and no scrape is
answered. It cannot stop the kernel from completing TCP handshakes and
queueing datagrams on listeners bound while staged: the kernel may do so.
After the receipt the workers take what waits; that is not a delivery to a
backend. On a refusal or stop before serving, closing the listeners this
run bound resets or drops what waits on them; an inherited listener is only
closed by this process, never shut down, and what waits on it stays with
its holder.

The decision reads the stop signals once more. If that read cannot be
verified (a failed poll, an error or hangup flag, ready without data, a
failed or short read) the start is refused before serving, naming the
failure (`the activation decision could not verify the stop signals`);
an interrupted call is asked again. A promise that no client is even accepted before the receipt
needs an exposure gate outside zl4 (a firewall rule or a load balancer
that waits for the receipt). zl4 makes no such promise itself.

---

## Kernel requirements

zl4 supports Linux **6.12** and newer, and recommends **6.18.60** or newer
(ADR-0027). CI runs the full test suite on both, and performance is measured on
the recommended kernel.

At startup, before any worker exists, zl4 checks what the kernel's io_uring can
do; it does not read the version string. It sets up a ring with the flags every
worker ring uses, requires the setup's `IORING_FEAT_EXT_ARG` bit, lists the
opcodes, and submits one NOP and waits for it, so a policy that refuses
`io_uring_enter` or `io_uring_register` is caught there too.
On the same ring it checks each optional kernel feature a knob turns on: the
opcodes for `zerocopy_min`, the setup's feature bit for `recv_bundle`, and for
`napi_busy_poll` a registration with the settings every worker will use. The
workers rely on that check and do not repeat it.

- If a core kernel feature is missing, or io_uring is refused, zl4 refuses to
  start and says which one, with the errno and the fix.
- If an optional kernel feature a knob turns on is missing, zl4 refuses to
  start and names the knob.
- If the kernel is older than 6.12 but has every core kernel feature (for
  example a vendor kernel with backports), zl4 starts and logs that the kernel
  is unsupported.

| Feature | Since | Kind |
|---|---|---|
| `IORING_ENTER_EXT_ARG`: a draining worker's wait bounded by its deadlines | 5.11 | core |
| Provided buffer rings, multishot accept | 5.19 | core |
| Multishot `recv` (TCP relay) and `recvmsg` (UDP listener), `SINGLE_ISSUER` | 6.0 | core |
| `DEFER_TASKRUN`; UDP replies sent with their address on `IORING_OP_SEND` | 6.1 | core |
| `zerocopy_min`: `SEND_ZC` / `SENDMSG_ZC` | 6.0 / 6.1 | optional |
| `zl4_zc_copied`: `IORING_SEND_ZC_REPORT_USAGE`, asked on every zero-copy send | 6.2, and 6.1.y from 6.1.2 | with `zerocopy_min` |
| `napi_busy_poll`, `napi_prefer_busy_poll`: `IORING_REGISTER_NAPI` | 6.9 | optional |
| `recv_bundle`: `IORING_RECVSEND_BUNDLE` | 6.10 | optional |
| `napi_tracking static`: `IO_URING_NAPI_TRACKING_STATIC` | 6.13 | optional |

Core kernel features are used unconditionally, so the code needs 6.1 at the
very least. An optional kernel feature is used only when its knob is on. If
the kernel cannot provide it, zl4 refuses the knob at startup; it never
ignores it silently. Defaults do not depend on the kernel.

Known issues by version. These are documented, not enforced, because vendor
kernels backport fixes into older sublevels:

- **Before 6.12.115, 6.18.60 and 7.2.14**, a multishot poll can lose a retry
  wakeup (`937d38dcacd6`). Every multishot receive and accept depends on that
  wakeup.
  - Upstream 7.0.y reached end of life without the fix.
  - Ubuntu 26.04's 7.0.0-42.42 does not carry it either.
- **`recv_bundle` on 6.12.y below 6.12.36**: bundles never form, because the
  retry chain arrived in .36. The symptom is a bundle span of exactly 1.0
  (ADR-0020).
- **`napi_tracking dynamic` before 6.12.115, 6.18.60 and 7.2.14**: tracked
  NAPI ids never expire (`9c151648780d`).
- **6.1**: there is no inline multishot retry cap (`76b367a2d831`, in 6.6.y
  from 6.6.17), so one flooding connection can monopolise a worker.

### Deployment: io_uring must be allowed

zl4 has no epoll fallback. Some hosts and runtimes block io_uring by default;
then zl4 refuses to start and says why:

- **RHEL 9.3+ and 10, and their rebuilds**, ship
  `kernel.io_uring_disabled = 2`. Fix it either way:
  - set it to 0: `sysctl -w kernel.io_uring_disabled=0`;
  - or set it to 1 and set `kernel.io_uring_group` to a group zl4 runs in.
- **Containers**: the default seccomp profiles of Docker 25+, containerd 2.0+,
  CRI-O and Podman block `io_uring_setup`, `io_uring_enter` and
  `io_uring_register`. Run zl4 with a profile that allows those three: start
  from the runtime's default and add them.
- **Kubernetes**: pods run unconfined unless one of these applies:
  - the kubelet's `seccompDefault` is on (Talos turns it on);
  - the namespace enforces Pod Security "Restricted", which needs a
    `Localhost` profile like the one above;
  - the cluster is GKE Autopilot, which does not accept custom profiles, so
    zl4 cannot run there.

---

## Tuning

**On a virtio-net guest without `VIRTIO_NET_F_RSS` — which is what this one
is — the box boots in the textbook configuration. Check it, then leave the NIC
alone.**

An earlier version of this section recommended pinning the NIC's queue
interrupts to the worker cores and called it the largest single factor measured,
worth +32.6% requests per core. **That was measured against the wrong baseline,
and the recipe it recommended is not the textbook's.** Re-measured on 2026-08-30
against a stock NIC — the box exactly as it boots, no commands run — that
recipe, which maps all sixteen queues two per worker core, is **-28.8% requests
per core**, on two rentals with non-overlapping ranges. The textbook
configuration itself — as many queues as worker cores, each queue's interrupt on
its own core, `ethtool -L combined $W` plus 1:1 pinning — measures **the same as
stock** (+3.7%, inside stock's own spread). ADR-0016 has both;
`docs/research/data/2026-08-30-textbook/` has the logs, and
`docs/research/2026-08-30-textbook-nic-tuning-on-virtio-net.md` has the
kernel-source explanation.

The reason is that stock already *is* that configuration. Without
`VIRTIO_NET_F_RSS` this device does not hash: it steers each flow's packets back
to the queue the guest transmitted that flow on. `virtio_net` installs a 1:1
CPU-to-queue XPS map and matching IRQ hints at boot, so a proxy whose workers
sit on cores `0..W-1` already transmits on exactly *W* queues and already
receives their interrupts on exactly those cores. And because this device
negotiates no interrupt moderation, how much each interrupt batches is set by
the per-queue packet rate alone: two queues per core halves it, and each
interrupt then carries 2.4 packets instead of 6.8 — 2.8x the interrupts for the
same 1.97 receive packets per request.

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

Measured at -28.9% and -28.8% requests per core against leaving the NIC alone:
it pins sixteen queues two per worker core, and the cost is the split, not the
pinning. It is here because it is still the right thing on a NIC whose XPS map
has been cleared, and because ADR-0016's `baseline -> affinity` figure of +20.2%
is real against that state. For the textbook 1:1 layout run `ethtool -L $IF
combined $W` first — and note the driver's own map after that is two CPUs per
queue on a 16-vCPU guest, so the loops below are still what makes it 1:1. Stop
`irqbalance` first or it will drift the affinities back:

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

**What not to bother with, measured (2026-08-30, third rental, six rotated
invocations each).** RPS (`rps_cpus` over the worker cores) costs 12.5% per
core — 36–42k against stock's 43–47k, ranges not overlapping — because the
device's interrupt rate is unchanged and every redirected packet pays a backlog
queue and an IPI, to spread work that was already spread. RFS
(`rps_sock_flow_entries` + `rps_flow_cnt`) measures the same as stock, inside
its spread — consistent with the sourced prediction that it records the core
already taking the interrupt. Whether it engaged at all was not checked then;
it has been since (2026-08-31, fourth rental): with an RPS mask beside the
flow tables the socket table overrides the map for every known flow — `rps ->
rpsrfs` is +33.7% per core, and NET_RX invocations stay at stock's count where
RPS more than doubles them. RFS engages; there is simply nothing left for it to move.
The same rental put RPS over all sixteen CPUs at −31.4%, worse than the
worker-core mask, despite recruiting eight idle cores for 39% of the softirq.
Software
interrupt coalescing (`napi_defer_hard_irqs` + `gro_flush_timeout` at 50 µs)
costs 12% — 37.6–38.7k, the tightest range of the run, not overlapping stock's —
because the timer re-polls sooner than the interrupt path already did. At
200 µs — above the ~140 µs turnaround — the same pair turns around
(2026-08-31): **+7.1% per core**, ranges disjoint, 78 packets per interrupt
against stock's 7. The one software knob measured to beat stock, priced in
latency at a fixed connection count (−8.6% throughput). Accelerated RFS cannot be configured on
`virtio_net` at all. The kernel's own `Documentation/networking/scaling.rst`
calls RPS "probably redundant and unnecessary" once each core has its own
receive queue, and here each core does.

**Queue count.** Cutting to the worker count with 1:1 pinning is the textbook
case above and measures the same as stock. Cutting far below it batches harder
and trades latency for CPU: `ethtool -L combined 2` at two workers cost 45% of
throughput and doubled p99 at 35% proxy CPU. Spreading one core's flows over
*more* than one queue is what costs — the -28.8% above is exactly that. It is
queues *per core* that matters, and one is the number.

**Two limits appear under load, both per queue, neither in the guest's CPU.** At
1,536 connections every eight-queue configuration (`stock`, the textbook,
RPS) plateaus at 211–216k req/s with the proxy at 35–47% of its cores,
receiving 34–38 packets per interrupt; the sixteen-queue recipe above reaches
261k at 83%. The device hands each queue about 53k packets/s each way and no
more, whatever the guest does — so on this host **the queues your workers
transmit on are a throughput ceiling**, roughly 27k req/s of this workload per
queue, and past it more queues buy throughput at about twice the CPU per
request. And at 3,072 client connections the proxy carries 6,144 flows through
its tap, past the Linux `tun` driver's 4,096-flow table: the unrecorded third
falls back to a hash over every queue, `stock` starts taking interrupts on
cores 8–15 and drops from 72k to 47k per core. A proxy that must hold more than
~2,000 client connections on this host should expect that; the sixteen-on-eight
recipe is the one layout immune to it. Both are inferred about the host from
guest-side symptoms (`docs/research/data/2026-08-30-textbook/`); the reference
backend runs one `vhost` thread per queue pair and a 4,096-entry flow table,
which is the parsimonious reading.

**On a physical NIC none of this transfers unchanged.** An RSS NIC hashes each
flow to a queue regardless of which core owns the socket, so the locality this
device gives away for free has to be built there — accelerated RFS, ntuple
filters, or `reuseport_steer cpu` below — and its hardware interrupt moderation
batches by time, so splitting queues costs far less. The same experiment there
may well have the opposite sign; it has not been run.

**`reuseport_steer cpu`** hands each connection to the worker on the core that
took its interrupt. It is off by default: measured on top of a NIC whose
interrupts already sit on the worker cores it was +5.5% and then -1.8% requests
per core, both inside the run-to-run spread. It is only correct where each
worker's core already takes the interrupts for its own connections — which
stock does here — and on an RSS NIC it is the mechanism that would create that
alignment.

**Memory per worker** is roughly `buffers × buffer_size` for the relay arena,
plus about 160 bytes per connection slot and 92 per UDP session slot. Default
settings come to ~256 MiB of arena per worker at 8192 × 32k. Reduce `buffers`
before reducing `buffer_size` if memory is tight; small buffers mean more
completions per megabyte.

**`recv_high`** bounds how much one connection can hold in each direction, in
bytes and in the buffers they take (see "Flow control") — unsent backlog and
zero-copy-pinned bytes both, so the sizing rule is honest with `zerocopy_min`
set. The product of `recv_high` and your expected number of
simultaneously-backlogged connections should stay well under the arena size,
or connections will spend their time parked on buffer exhaustion.

**`zerocopy_min`** is off by default. Measured on a NIC (ADR-0023),
`zerocopy_min 65536` relayed **+13% more bytes per core of proxy CPU** than
the copying path on a link-bound bulk relay, and +28% with `recv_bundle on`
— ahead of haproxy's splice by 7% and 21% — while half of the relayed bytes
still went through sends below 64 KiB (`zl4_zc_bytes` against the relayed
bytes ≈ 0.5: at ~14 MB/s per connection, what arrives between one send's
completion and the next is under 64 KiB more often than not — an account
ADR-0024's rows contest, a lower threshold having lowered the share). On 64 B
request/response traffic the knob is inert and free (+0.2% per core at
64k, +1.6% at 32k, no zero-copy send issued). A lower threshold does not
reach the other half: 32k and 16k measured on the same rig (ADR-0024)
landed at the 64k figure per core (+0.0% and −2.5%) and carried *fewer*
zero-copy bytes (0.40–0.43 of the relayed bytes against 0.49–0.50). The first NIC reading of the reason was mixed (ADR-0024): at the default
four zero-copy slots per direction, median
`zl4_zc_no_slot / (zl4_zerocopy_sends + zl4_zc_no_slot)` was 0.413 at
64 KiB, 0.448 at 32 KiB and 0.583 at 16 KiB. An amended causal intervention
then held the threshold at 32 KiB and raised only the compiled slot count to
eight. Median slot loss fell from 0.452 to 0.046 and median zero-copy share
rose from 0.402 to 0.795, with the required sign in every matched round.
That establishes that the four-slot cap materially contributes to the 32 KiB
share loss. Eight slots remains an experimental build option, unsupported for
production (ADR-0026). On the same NIC rig it relieved that pressure, but it
missed the precommitted +5% per-core payoff at both 64 and 32 KiB, so four
stays. It also raises `Conn` from 152 to 184 bytes, and its unprivileged
memlock, slow-reader isolation, teardown and latency behaviour were never
validated. What the knob costs on writes between those sizes —
larger than a 64 B exchange, smaller than a saturated bulk stream — where
page pinning is expected to cost more than the copy, is still unmeasured. Start at 64k for large objects; lower is measured not to
help. Whether it is delivering: `zl4_zc_bytes` against `zl4_bytes_up` +
`zl4_bytes_down` says how much of the traffic it carries; `zl4_zc_enomem`
says the pins were refused (a process without `CAP_IPC_LOCK` is charged
`RLIMIT_MEMLOCK`, and zl4 only lifts the soft limit to the hard one at
startup); `zl4_zc_copied` says the kernel reported a copy — on loopback
that is every send, and on a NIC its row below says what a small non-zero
value is.

**`presize_fds`** (default `on`) sizes the process's fd table for
`max_conns` at startup, before any thread exists. Left to grow on demand,
each doubling of the table is a `synchronize_rcu()` in a multi-threaded
process — 12–17 ms with no accept or connect completing — and a fresh
proxy crosses six of them in its first 1024 connections (ADR-0022). `off`
exists for the A/B that measured it.

**`recv_bundle`** sets `IORING_RECVSEND_BUNDLE` (Linux 6.10) on the TCP
multishot receives: one completion may then span several provided buffers —
one `recvmsg` call and one CQE where the default path pays one per
`buffer_size` of arriving data. It does not touch the copy itself, only the
per-buffer machinery around it, so its candidate win is bulk transfer and it
should be invisible on small messages. Off by default, as measured in
ADR-0020. On a kernel without `IORING_FEAT_RECVSEND_BUNDLE` it is refused at
startup, not ignored.

**`napi_busy_poll`** registers each worker's ring for NAPI busy polling
(`IORING_REGISTER_NAPI`, Linux 6.9+): a worker with nothing to complete polls
the NIC queues its sockets were last seen on for up to that many microseconds
before it sleeps on the interrupt. That is CPU spent to take the
interrupt-to-wakeup path out of each request's latency. **Measured over
virtio-net (2026-08-31, fourth rental) and off by default because it loses**:
23–29% of per-core throughput at 50/100/200 µs, buying worst-p99 only when the
window nears the device's ~140 µs interrupt turnaround — −25% at 100 µs,
nothing at 50, −3% at 200, where stock's own p99 had tightened. The poll
consumes packets in task context but barely lowers the interrupt count, so the
spin costs more than the wakeups it skips at any unsaturated point; see
`docs/research/2026-08-31-software-knobs-on-virtio-net.md`. Refused at
startup, not ignored, on a kernel that cannot do it. The value is
microseconds, bare or with `us`.

**`napi_prefer_busy_poll`** asks the kernel to keep a polled queue's interrupt
masked after the poll and re-arm it from `gro_flush_timeout` instead, which it
only does where the device's `napi_defer_hard_irqs` and `gro_flush_timeout`
are both set — the `defer` knobs above; `napidefer` is that combination. Needs
`napi_busy_poll`, and is refused without it. Measured: it does remove the
interrupts (100–180 packets per one) and per-core lands at plain
`napi_busy_poll`'s level anyway — the spin replaces the cost it saved. Its one
measured win is a few percent of throughput on a box already saturated past
the per-queue delivery ceiling.

**`napi_tracking`** picks who maintains the busy poll's list of NIC queues
(`dynamic`, the 6.9 default: the kernel re-learns an id on every poll arm and
is meant to expire it after 60 s idle, which it does only from 6.12.115,
6.18.60 and 7.2.14; `static`, Linux 6.13+: the worker registers the
ids itself, probed via `SO_INCOMING_NAPI_ID` on each accept and upstream
connect). The poll loop is identical either way — static removes the
per-event bookkeeping and makes the polled set independent of traffic
history. Ids are learned from TCP connections only: a worker whose traffic
is mostly UDP busy-polls whatever its TCP sockets taught it, where dynamic
would have learned from every poll arm. Needs `napi_busy_poll`; refused at
startup, not ignored, on a pre-6.13 kernel. Measured against `dynamic` on a
7.1.8 virtio-net box (2026-09-03, issue #47): the same past-knee tail (c256
p99 26 vs 25 ms), the same CPU per request (within 0.3% at c256, −2.4% at
c48, both inside the round spread), and `zl4_napi_ids_tracked` settling at
126–128 over 8 workers — all, or all but one or two, of the box's 16 RX
queues per worker, because RSS spreads each worker's connections over
every queue. **Static is
the recommended mode wherever `napi_busy_poll` is on and the kernel allows
it**: the numbers stay inside the spread and the polled set stops depending
on traffic history. The default stays `dynamic`: `static` needs 6.13, above
the 6.12 floor, and defaults do not depend on the kernel (ADR-0027).

**System limits** worth raising for large deployments:

```
net.core.somaxconn
net.ipv4.tcp_max_syn_backlog
net.ipv4.ip_local_port_range      # ephemeral ports for upstream connections
fs.file-max
```

`RLIMIT_NOFILE` is raised to the hard limit automatically at startup. Each TCP
connection costs two descriptors, each UDP session one. A worker whose accept
runs out of descriptors, files or kernel memory warns once, naming which, and
retries every `tick` until it accepts again, which it logs too. Connections
wait in the listen backlog meanwhile and do not count in `zl4_conns_rejected`
(#117).

---

## Metrics

`GET /metrics` on the `stats` address, Prometheus text format, aggregated
across workers. The endpoint answers one client at a time and gives each at
most two seconds per read or write, so a client that never sends its request,
or never reads the answer, cannot hold it (#109). Counters worth watching:

| Metric | Meaning |
|---|---|
| `zl4_conns_active` | Should return to zero when idle. A drift means leaked state. Decremented when close *begins*, so it cannot see a connection stuck closing — that is `zl4_conns_live`'s job. |
| `zl4_conns_live` | Connection objects not yet reclaimed by the pool, `.closing` ones included. Also zero when idle; if `conns_active` is zero and this is not, connections are stuck waiting on completions that never arrive (see issue #21). |
| `zl4_buf_exhausted` | Receives that ran short of a buffer, TCP and UDP alike: an `ENOBUFS` completion, or a receive due while every buffer was held, which parks; an `ENOBUFS` whose re-arm parks counts once. Check `zl4_zc_held_*` and `zl4_backpressure` before raising `buffers`: slow zero-copy receivers pinning the arena look identical from this counter alone, and a bigger arena feeds them instead of fixing them. Only with those quiet does sustained height mean the arena is undersized. A parked receive waits for a free buffer rather than failing again (#28, #125), and a receive that queues behind parked ones while buffers are free is not counted (#183). |
| `zl4_timeouts` | TCP relays and UDP sessions ended by `idle_timeout`: their peers were silent for all of it. A TCP relay that still held bytes for a peer that took none is reset, not closed (see "Idle timeouts"). |
| `zl4_local_waits` | Idle deadlines that passed while zl4 itself was what the relay or session waited for: something its peer had sent was still unread for want of a buffer, or received and not sent because the ring refused it. The peer is not idle, so the relay is kept (see "Idle timeouts"). A relay counts once per `idle_timeout` it is kept. Rising means zl4 is short, most often of `buffers`. |
| `zl4_local_wait_closed` | TCP relays ended at such a deadline all the same, because they also held buffers for a peer that had taken none of the bytes for `idle_timeout`. What waited unread was not relayed, so both peers are reset. Not in `zl4_timeouts`. |
| `zl4_backpressure` | Receives paused by `recv_high`. Normal under bulk load. |
| `zl4_connect_failed` | Upstream connects that exhausted their retries. |
| `zl4_peer_resets` | Relays ended by the peer — reset, aborted, or gone before we could write. The other peer is reset too (see "How a relay ends"). Routine; rises with client churn. |
| `zl4_io_errors` | Socket errors that are *not* a peer going away. Should be near zero; investigate if it is not. |
| `zl4_udp_dropped` | Datagrams shed — malformed, oversized, no session, backlogged, received before the flow's first request, one that found the send buffer full (`zl4_udp_failed{direction,reason="send_buffer_full"}`), or lost to a signal on send. |
| `zl4_udp_source_unavailable` | New UDP flows refused because this host had no local source port (the automatic range, `net.ipv4.ip_local_port_range`, is full, counting every other program's sockets) or source address for their upstream socket. Each one's datagram is also in `zl4_udp_dropped`; no session opens and the backend is not blamed, and the flow's next datagram tries again. Some are refused without asking the kernel: its search for a port takes milliseconds of the worker's time when there is none, so after one that took long the worker asks no more for eight times as long as it took, at most 64 ms (see "UDP"). A move refused for the same reason (`zl4_udp_moves_refused{reason="source"}`) counts here too and keeps its binding. Sustained growth means widen the range or move other port users off it (#168, #172). |
| `zl4_udp_flows_refused{reason}` | New UDP flows refused before a session existed, one series per bounded reason: `draining`, `no_backend`, `sessions` (also in `zl4_conns_rejected`), `descriptors` (EMFILE/ENFILE), `memory` (ENOBUFS/ENOMEM), `socket` (any other socket failure), `source` (also in `zl4_udp_source_unavailable`, which counts refused moves too), `connect` (the backend's: also in `zl4_connect_failed`), `cell_flows` (the flow's enforced cell already holds its `max_flows` bindings, retiring ones included; #182) and `reuse_distance` (no source port was to be had that has been silent for `udp_reuse_after`: the free ones still rest, this worker has as many resting as it may, the flow's cell has as many ports as it may, or the run waits after its start because it does not know what an earlier one used; not in `zl4_udp_source_unavailable`; #187). The reasons are disjoint and each refused datagram is also in `zl4_udp_dropped` once; do not add them to it. Every reason but `connect` is the proxy's own shortage or state: no backend is penalised, and the flow's next datagram tries again (#188). `draining`, `no_backend`, `sessions`, `descriptors`, `memory`, `source`, `cell_flows` and `reuse_distance` log nothing per datagram. `socket` and `connect` are unexpected failures: each refused datagram also logs one `[error] socket: <errno>` or `[error] connect: <errno>` line, so a persistent cause (for example a seccomp or LSM policy that denies the socket) repeats that line once per new-flow datagram. |
| `zl4_udp_sessions_active` / `zl4_udp_sessions_retiring` / `zl4_udp_sessions_allocatable` / `zl4_udp_sessions_allocatable_min` | Session slots by state (#187): open in lookup; retiring, out of lookup but still owed a completion, which holds the slot, its flow credit and its send charges until its last one; and free, read from each worker's table, summed, and the fewest on any one worker. A flow can use only its own worker's slots, so `allocatable_min` is what the unluckiest new flow can count on. A slot freed by a retiring binding returns only at its last completion; do not read free capacity from `active`. |
| `zl4_udp_ports_resting` | Source ports of ended UDP flows that no flow may have yet (`udp_reuse_after`, see "UDP"), each with its socket and descriptor. Added to `zl4_udp_sessions_active` and `_retiring` it is what zl4 holds of the automatic range (#187). |
| `zl4_udp_ports_rested_again` | Times a resting port turned out to have received a datagram and started its rest again: a backend answers later than its flows live, or keeps sending to one that is over. Each is a datagram that without the rest could have reached another client (#187). |
| `zl4_udp_oversized` | The part of `zl4_udp_dropped` that was longer than a relay buffer has room for, in either direction (see "UDP"). Load does not cause these and shedding load does not cure them: raise `buffer_size`. |
| `zl4_udp_moves_attempted` / `zl4_udp_sessions_moved` / `zl4_udp_moves_deferred` / `zl4_udp_moves_failed` | Moves of an open UDP flow to a new binding that a movement policy asked for, and how each ended: committed, deferred for a local shortage (session slot, descriptor, source port, buffer for the return receive, submission room) or a drain, or failed because no backend that is up could be had. `attempted` is the sum of the other three. A move commits only once its replacement is had whole; a deferred or failed one leaves the flow on the binding it had and drops the datagram that asked, counted in `zl4_udp_dropped` and in `zl4_udp_rejected{direction="up",reason="move"}` (#172). `zl4_udp_moves_refused{reason}` gives each refused move once by bounded reason: the new-flow reasons of `zl4_udp_flows_refused`, which a move's refusal never enters, plus `buffers` (every buffer held, so the new return receive would park), `submission` (no ring room for the replacement's receive, the old binding's cancel, and the datagram's send), `budget` (the triggering datagram would exceed an enforced cell's send budget; that datagram is counted in `zl4_udp_rejected{direction="up",reason="budget"}`, not under `move`; #182), `retiring` (an enforced cell's `flow_max_retiring` or `max_retiring` is reached; #187) and `recovery` (the flow's cell funds its replacements and this worker held no whole reservation; #173). Only `no_backend` and `connect` are failures. A move refused for `sessions`, `source` or `connect` also counts in `zl4_conns_rejected`, `zl4_udp_source_unavailable` or `zl4_connect_failed`, as a new flow's refusal does. This build has no movement policy, so all of these stay zero (#162 is held). |
| `zl4_cq_overflow` | Completions the kernel had to stash. Non-zero means the ring is undersized: raise `sq_entries`. |
| `zl4_sq_full` | Submissions the ring refused even after the worker submitted. Should always be zero. Refused work is asked for again within milliseconds, until the ring takes it, and stalls for as long as the ring refuses; each such retry that is refused counts here too. Refused datagrams are dropped and counted in `zl4_udp_dropped`. |
| `zl4_cqes` / `zl4_enters` | Completions per syscall. Higher is better; this is the batching ratio. |
| `zl4_stale_gen` / `zl4_stale_free` | The lifetime machinery's second line of defence firing: a completion from an earlier life of a reused slot (`stale_gen`), or one naming an object back on the freelist (`stale_free`). **Both must be zero.** Non-zero means a submission escaped reference counting: report it as a bug with the log around it. |
| `zl4_zc_held_up` / `zl4_zc_held_down` | Payload bytes pinned by in-flight zero-copy sends awaiting their notification, per relay direction. Only non-zero with `zerocopy_min` set. Counted inside the `recv_high` backlog bound (since the issue #20 fix), so this gauge shows how much of a direction's bound is pins rather than unsent backlog. |
| `zl4_zc_partial` | Zero-copy sends that ended inside a buffer, leaving a kernel-referenced prefix in the backlog. Since the issue #24 fix the buffer is pinned until the notification, so this counts defused hazards rather than open ones. |
| `zl4_zc_no_slot` | Sends that met `zerocopy_min` with no ENOMEM backoff active but went through the copying path because every compiled per-direction zero-copy slot still had a notification owed (four by default). Sends below the threshold and sends refused under `zc_backoff` do not count. Compare with `zl4_zerocopy_sends`; at 32 KiB, raising the experimental compiled count from four to eight cut median slot loss from 0.452 to 0.046 and raised median zero-copy share from 0.402 to 0.795, establishing the default cap as a material cause of the lost share (ADR-0024). |
| `zl4_zc_send_size_bytes` | Cumulative histogram of the payload bytes prepared on eligible send SQEs, split by `path="zerocopy"` and `path="no_slot"`. This is the whole chain for `SENDMSG[_ZC]` and the first buffer when scatter/gather context exhaustion falls back to `SEND[_ZC]`; a later partial completion does not change it. Sends under the threshold or under backoff are absent. Buckets are 16, 32, 64, 128, 256, 512 KiB, 1 MiB and `+Inf`, with `_sum` and `_count`; the counts agree with `zl4_zerocopy_sends` and `zl4_zc_no_slot`. |
| `zl4_zc_enomem` | Zero-copy sends the kernel refused with ENOMEM, retried as copying sends: one per refused submission, and the backoff that follows holds until a notification returns pages on that direction, or until nothing is owed on it (#61). That is io_uring's memlock accounting, not optmem: pinned pages charged against `RLIMIT_MEMLOCK`, only for a process without `CAP_IPC_LOCK` (root in the init namespace has it and is never charged); which sends are charged depends on the kernel, and `zl4_zc_enomem`'s doc in `src/metrics.zig` has the reading. Sustained growth means zero-copy is being paid for and not delivered: raise the hard `RLIMIT_MEMLOCK` (zl4 lifts the soft limit to it at startup), grant `CAP_IPC_LOCK`, or raise `zerocopy_min`. |
| `zl4_zc_bytes` | Bytes sent on zero-copy submissions, counted at the byte-count completion. Against `zl4_bytes_up + zl4_bytes_down` it is the share of relayed bytes that went zero-copy. |
| `zl4_zc_copied` | Zero-copy notifications reporting `IORING_NOTIF_USAGE_ZC_COPIED`. The kernel sets the bit for two different things: a send it copied instead of sending from the pinned pages — no scatter-gather on the route, or a packet delivered to a local socket, which it always copies (on loopback this counter equals `zl4_zerocopy_sends` less `zl4_zc_enomem`, so a loopback rig cannot price the knob) — and a send whose pages went wholly into the previous send's still-unsent skb, whose notification is *linked* behind the previous one and reported as copied although nothing was — `zl4_zc_copied`'s doc in `src/metrics.zig` has the reading. On a NIC the second is what this counts: 0.5–1.8% of `zl4_zerocopy_sends` on the 2026-09-04 rental while a kernel probe counted zero copies (ADR-0023), and 4.3–4.7% at `zerocopy_min 32768`, 17.4–17.8% at `16384` on the same rig's second rental (ADR-0024, unprobed). The first slot-counter rental reproduced the pattern at 4.7–4.8% and 18.2–19.0%, with 1.6–2.0% at 64 KiB; this counter did not decide that sitting: the smaller the send, the more often its pages join the previous send's unsent tail. Read a NIC value against that baseline; a value near `zl4_zerocopy_sends` is a route without scatter-gather or a local delivery. Meaningful only while `zl4_zc_unreported` is zero: that counts the zero-copy sends issued without the reporting flag after a kernel below 6.2 refused it. |

`zl4_worker_conns_active{worker="N"}` breaks the connection gauge out per
worker, so a skewed deal from the reuseport hash shows up in the metrics
rather than only under external CPU sampling.

### Reconciling UDP work

Use quiescent scrapes from the same process, or its final counters. A scrape
reads independent worker counters, not an atomic snapshot. `direction="up"`
is client to backend; `down` is backend to client. For each direction, take
changes in the following `zl4_udp_` series, summing only the reasons within
one series:

```
received = rejected + packets_up (or packets_down) + change in deferred
packets_up (or packets_down) = local_completed + failed + cancelled + change in pending
```

* `received` counts datagrams taken off a socket, even empty and oversized
  ones. `rejected{direction,reason}` partitions pre-queue losses into
  `oversized`, `malformed`, `admission`, `backlog`, `closing`, `submission`,
  `move`, `budget`, `early` (`down` only: on the flow's upstream socket before
  its first request was sent). `flows_refused` breaks down `admission`, `moves_refused`
  breaks down `move` (#172; with its own `budget` reason for a move's
  trigger, whose datagram is in `budget`, not `move`), and `zl4_cell_shed`
  breaks down `budget` by cell, scope and kind (#182). `deferred` is a gauge of datagrams
  retained before queueing, currently zero: a refused send is shed, never
  retried. A parked receive hasn't taken another datagram yet.
* `packets_up` and `packets_down` keep their original **queue-time** meaning,
  as do UDP contributions to `zl4_bytes_up` and `zl4_bytes_down`. `pending`
  counts queued sends still awaiting their own completion, including empty
  ones. `local_completed` means the kernel returned exactly the payload length;
  **none of these series means the peer received anything**.
* `failed{direction,reason}` partitions terminal send failures into
  `message_size`, `send_buffer_full`, `local_resource`, `interrupted`,
  `socket`, `short`. `send_buffer_full` is a datagram that found no room
  in the send buffer of the socket it leaves on, the listener's or its flow's:
  it does not wait there, and it is not in `io_errors`. What the kernel drops
  after it took a datagram, in a device's queue for one, zl4 cannot see.
  `cancelled` counts a send's own cancellation result. Legacy `dropped`
  overlaps all rejections, `send_buffer_full` and interrupted sends; `oversized`, `io_errors`
  and the refusal counters are not extra losses. `receive_cancelled` and
  `receive_errors{direction,reason}` (`buffers`, `interrupted`, `refused`,
  `socket`) describe operations, **not** datagrams. For instance, ICMP can
  arrive after a locally completed send.
* `kernel_drops_observed` counts sampled socket drops (`SO_MEMINFO`) outside
  this ledger. Each worker visits one listener and one session slot per tick
  in rotation and samples again before closing. The count is a lower bound:
  unsampled sockets or intervals, multiple 32-bit wraps and losses after the
  last sample are unknown. No series until the first successful sample in
  that direction; never fill an absent value with zero. `kernel_drop_samples`
  and `kernel_drop_sample_errors` count successful and failed reads. They
  don't establish coverage of every socket or count end-to-end loss.

---

## Layout

| File | Contents |
|---|---|
| `src/main.zig` | CLI, auxiliaries, signals, the shutdown order |
| `src/plan.zig` | The run plan: endpoint coverage, workers, steering, and the shared state built from it |
| `src/claim.zig` | Endpoint claims taken before any public bind, and what they do not protect |
| `src/inherit.zig` | Listening sockets borrowed from the parent (`LISTEN_FDS`), and what borrowing is not |
| `src/stop_deadline.zig` | `stop_timeout`: the kernel timers that end a stop, and main's receipt of a cut |
| `src/workers.zig` | Worker startup, readiness barrier, steering, shutdown ownership |
| `src/worker.zig` | Event loop, completion dispatch, `user_data` encoding |
| `src/tcp.zig` | TCP relay state machine |
| `src/send_pipeline.zig` | A relay direction's send side: backlog, zero-copy slots, releases |
| `src/udp.zig` | UDP session relay and flow table |
| `src/recovery.zig` | What a cell holds for binding replacements, from the start to the stop |
| `src/port_search.zig` | How often a worker asks the kernel for a source port once ports are short |
| `src/reuse.zig` | When a UDP source port may carry another flow: resting ports, and their last use for the next run |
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

A kernel-side profile of both benchmark loads (2026-08-31,
`docs/research/data/2026-08-31-kernel-profile/`) breaks the system share
down: under request/response it is TCP transmit machinery with the loopback
receive inlined into it, with copies and io_uring's own dispatch both in the
noise; under bulk the copies are the largest single component (~37% of zl4's
CPU). ADR-0011 and ADR-0005 carry the consequences.

Measurements that ruled optimisations *out*, so they are not attempted:

| Idea | Result |
|---|---|
| Smaller buffers for cache locality | No effect: 2k/4k/8k/32k/64k all within noise (85.9k-87.5k req/s). The kernel only touches the bytes it fills, so arena stride does not matter. |
| Finer timer granularity | `tick` 250ms vs 25ms: no change. |
| Smaller submission ring | `sq_entries` 4096 vs 256: no change. |
| Larger buffer pool | Actively harmful before the pre-fault fix; neutral after. |
| BPF sockmap socket splicing | Proven to work, then measured **2-5x slower** than a plain userspace relay at every message size (1 KiB: 935 vs 194 MB/s). It replaces one batched 64 KiB read/write pair with a per-skb BPF invocation plus `sk_psock` queueing. Probe and benchmark kept in `bench/`. |
| `splice` zero-copy relay | `IORING_OP_SPLICE` has no fast-poll path, so idle connections park an io-wq thread each, and it costs four extra descriptors plus pinned pipe memory per connection. Bulk is already at parity with nginx, so the copies are not the limit. |
| Direct descriptors (fixed files) | Would remove one `fget`/`fput` pair per fd-bearing operation — the two sends per relayed request, since multishot ops hold their file reference — which the kernel profile prices at ~0.8% of zl4's CPU. The obstacle is not `getpeername` (accept fills the peer address fine) but multishot accept's single address buffer, which many completions would race; ADR-0012 has the corrected reasoning. Under 1% is not worth designing around. |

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
workers, on loopback and over a real NIC. Three things below are now measured,
and one remains unverified:

* **NIC interrupt locality — measured three times.** Reported here as +32.6%
  requests per core for no zl4 change at all; re-measured 2026-08-30 against a
  stock NIC rather than against one whose XPS map the benchmark had itself
  cleared, the same recipe is **-28.9%**; measured a third time the same day
  against the textbook configuration it was standing in for, the recipe is two
  queues per core and *that* is the whole cost — the textbook's one queue per
  core measures the same as stock. On virtio-net the driver's own defaults
  already put each worker's receive interrupts on that worker's core, because
  the device mirrors the transmit queue rather than hashing. **Tuning** above
  now says to check and leave it alone; ADR-0016 has all three measurements
  and why they differ.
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
* **`IORING_REGISTER_NAPI` busy-poll — measured 2026-08-31, stays off.** It
  costs 23–29% of per-core efficiency at every poll window tried (50, 100,
  200 µs) and buys worst-p99 only near the device's ~140 µs interrupt
  turnaround; the prefer variant removes the interrupts and keeps the cost,
  earning its spin only past the per-queue delivery ceiling. Loopback cannot
  measure it — there is no NIC queue to poll — so CI proves only that the
  registration works and the proxy starts with it on; **Tuning** above has
  the numbers.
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

IPv6 TCP is exercised end to end in CI (2026-09-01, `bench/ipv6.sh`): a
`[::1]` listener with PROXY v2 relaying to a `[::1]` upstream, echoes
byte-exact, and the v2 IPv6 header — family byte, 36-byte address block,
both addresses, destination port — decoded by an independent receiver
rather than zl4's own encoder. IPv6 UDP, v6 `hash` balancing and PROXY v1's
v6 form remain unit-tested only. There is no epoll fallback and no runtime
configuration reload beyond the opt-in routing-policy update (server
`weight` and `assign`, see "Routing-policy updates").

## License

Apache License 2.0; see [`LICENSE`](LICENSE).
