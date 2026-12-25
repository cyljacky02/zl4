# #193: the evidence for #167's integrated candidate, and how to repeat it

The rules are the [contract](../../docs/research/2026-12-22-issue193-contract.md)'s. This
directory has the tools it needs, and no results: those of the judged
candidates are named in the
[evidence archive](../../docs/research/2026-12-25-issue167-evidence-archive.md).

## Repeat it

`C` is the frozen commit, `E` an empty directory for evidence.

| Step | Command | Where | Minutes |
| --- | --- | --- | --- |
| 1 | `build.sh ZIG SOURCE.tar $C OUT`, and again with `test/wire/movement-test-adapter.diff` | one arm64 guest | 2 |
| 2 | dispatch `test.yml` with `process_wire=true` on `C`, then `.github/qualify.py fetch --run ID --evidence $E` | CI, x86_64 | 45 |
| 3 | `arm64.sh BIN SOURCE.tar $C KERNEL OUT product adapter timed` | an arm64 guest per kernel | 30 + 7 + at most 45 (`cell_sustain`, #185) |
| 4 | #184's lane, by its [contract v4](../../docs/research/2026-12-22-issue184-matched-cost-contract-v4.md) | the same guests | 60 per kernel |
| 5 | `compare.sh GUEST setup BIN/zl4 $C`, then `compare.sh GUEST counted "..." $C $E/comparison/1` | the comparison guest, host otherwise idle | 95 |
| 6 | `.github/qualify.py verdict --commit $C --evidence $E` | any clean checkout of `C`, Python 3.12 or later | 1 |

`.github/qualify.py`'s head says where in `$E` each result goes. Step 5's
tables: `harness/analyse.py $E/comparison/N/rows.jsonl.gz $E/comparison/N/SESSION.json`.

Steps 3, 4 and 5 go by the contract's rule on the host's load. Each set, that
is each word after `OUT` in step 3, each lane and the comparison, has a place of
its own, `1` and then `2` if that was void, and there a log:

1. `hostload.sh PLACE/hostload.log &`, and wait until that file is there: the
   host has then been quiet for ten minutes;
2. the set;
3. when the set has ended, and after one more sample, `SIGTERM` to
   `hostload.sh`, which seals the log. If the set was stopped halfway,
   `hostload.sh PLACE/hostload.log last` before the next attempt;
4. `.github/qualify.py load PLACE/hostload.log`: exit 3 means void, and only
   then does the set run again.

## The comparison

One arm64 guest with four CPUs. Three network namespaces: clients, proxy,
backends, joined by veth pairs, and a second path to clients behind 2 Mbit/s
with a queue of 1 MiB. The proxy has one worker on one CPU of its own, 1 GiB
of memory without swap, no privileges and 200,000 descriptors. Load is open
loop: a message's time counts from when it was due, not from when it was sent.

| Workload | What | Cells |
| --- | --- | --- |
| W1 | one service, a staircase of rates: datagrams of 64 and 1,400 B, TCP exchanges of 64 B, 64 KiB up, 64 KiB down, new connections | 26 |
| W2 | a quiet TCP and a quiet UDP service, 500 messages/s each, alone (`base`) and beside: one UDP listener at 250,000/s (`o1`), two at 150,000/s (`o2`), 40,000 new connections/s (`oc`), slow TCP readers (`st`), slow UDP clients on a busy listener (`sx`), and `o2`, `st` and `sx` at once (`all`) | 35 |
| W3 | the quiet services through 3 s of light load, 4 s of overload and 8 s after it, UDP or new connections | 10 |

The slow UDP clients are 256, asking for 8,000 replies/s of 1,400 B. zl4 keeps
at most 64 replies waiting per client, so it takes that many to fill its 8,192
relay buffers, which is what a cell is there to prevent. With 8 clients, as
first planned, the arena never filled, and in uncounted runs cells made no
difference to the quiet services.

71 cells, five valid repetitions of each. `plan.json` is the plan the driver
reads. In W1 the one UDP listener counts as busy, so `zl4` has it in its cell;
a configuration without UDP listeners is the same with and without cells, so
W1's TCP kinds have no `zl4-nocell`. One service cannot be split between two
processes, so W1 has no `zl4-2p`.

### NGINX, tuned

Release 1.31.11, stream module only, built with `-O2`. Everything that is not
its default, and why:

| Setting | Reason |
| --- | --- |
| `listen ... reuseport`, `worker_cpu_affinity auto` | its documentation asks for the first with UDP; the second pins its worker as zl4's is |
| `worker_connections`, `worker_rlimit_nofile` | room for the 12,000 sessions that every contender may hold |
| `backlog=65535` | the same as zl4's |
| TCP `proxy_buffer_size 32k` | zl4's buffer size; the default 16k costs a second read per 64 KiB |
| `proxy_timeout` 60 s (UDP), 10 min (TCP), `proxy_connect_timeout 2s`, `worker_shutdown_timeout 10s` | the same limits as zl4's |

`multi_accept` stays **off**, its default. It was tried both ways in uncounted
runs on a busy host. On, one wakeup takes everything a listener has: single
runs of W1 held more datagrams on time at some rates, and beside 40,000 new
connections/s the quiet services got 264 and 271 of 1,500 messages on time,
against all of them with it off, while memory reached 670 MiB. This comparison
is about the quiet services. `nginx-alt` in `run.py smoke` is the other setting.

Socket buffers are the kernel's defaults for every contender, except that
`zl4`'s busy UDP listeners have `sndbuf 1`, which is part of the profile.

Every zl4 process has a `udp_reuse_dir` of its own, empty at the start of each
cell. `zl4-2p` needs that: with the default directory for both, the second
process finds the first one's record in use and opens no UDP flow for
`udp_reuse_after`.

### One account for all

What a proxy says of itself is kept in each row and decides nothing.

- **Rejected work.** Both ends number every message. For UDP, what was sent
  and did not arrive is split per listener and direction into `kernel`,
  dropped at one of the proxy's sockets without being read (the drop count of
  `/proc/net/udp`), and `not_forwarded`, the rest. For TCP, `told` counts
  messages whose connection was refused, reset or closed before the answer.
- **Memory.** Every 200 ms: the cgroup's memory, which includes TCP queues and
  received UDP datagrams, plus the bytes that the proxy's UDP sockets hold
  unsent, which the kernel charges to nobody. Median and peak of that sum, per
  step in W1 and per phase in W3.

### Validity

`harness/controls.py` runs first: clean runs that must report nothing, and
planted loss, duplicates, damage, delay, foreign replies, a dead proxy, one
stopped for a second, a load side that is too weak and a changed binary. If one
is missed the session ends. A cell is excluded only for what says nothing about
the proxy: a quiet service's generator late by over 5 ms (p99), an overload
that took over a fifth longer to send than planned, drops on the load side, a full slow path, stolen
CPU, a message of another run. It then runs again after the plan, twice at
most. No cell is excluded for its result, and every attempt stays in the rows.

A contender that does not start or dies, a message of this run at the wrong
recipient or damaged, a TCP reply in the place of an earlier one, and a cell
that ends without a result are `failures`.
Such a cell keeps its place and is not run again, and the session is not
valid. NGINX's master starts a worker again that was killed for its memory:
that is a result, in the row's `mem_events`.

`harness/analyse.py` reads all of it again from the rows. The attempts must be
the plan's, each once and in the seed's order, then the excluded ones; and
each repetition must have the plan's parameters, every service with all its
messages offered, and every figure that the contract asks for.

### Not equivalent

| | zl4 | NGINX stream |
| --- | --- | --- |
| Datagram longer than the buffer | refused whole, counted | its first `proxy_buffer_size` bytes are delivered; no datagram here is that long |
| Reload | routing policy without touching flows; everything else needs a restart | new workers beside the old; UDP sessions are cut |
| Replacement of the binary | the successor starts after the exit | overlapping |
| Budget per listener, and a count of what it shed | with an enforced cell | none |
| Health checks | active | passive only, in this build |

None of these is measured or scored. `zl4-2p` has no common policy, stop,
limit or metrics; what it costs an operator is not measured either.

### Limits

What the harness cannot split by size, by direction or by load step is named
in the contract's section on the comparison. In W1 the p50 and p99 of a load
step are medians over its 100 ms intervals, of the messages that arrived.

One arm64 guest on a desktop host, one kernel, veth pairs and no NIC, no
hardware counters. Softirq time is sampled by the tick. A veth pair does a
packet's receive work on the sender's CPU, so an overload does not also burn
the proxy's CPU in interrupts, as it would on a NIC. Contenders differ in many
ways at once: a difference between two proxies does not isolate one cause.
