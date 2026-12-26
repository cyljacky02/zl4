# Cells are removed: UDP does not wait, and a listener limits its own source ports

A cell was a set of listeners with declared requests and, if enforced,
hierarchical budgets of relay buffers, sends, bytes, flows and retiring
bindings on each worker. All of it is gone (#167; owner, 2026-12-25). Three
smaller mechanisms do what cells did in production:

- **No UDP send waits for room.** Every UDP send, reply or request, carries
  `MSG_DONTWAIT`. One that finds the send buffer full is dropped whole and
  counted (`src/udp.zig`, `SEND_FLAGS`).
- **`max_source_ports N`** keeps a UDP listener to N source ports in total over
  all workers, for flows being opened, open and retiring and for ports at rest
  (`src/reuse.zig`, `PortLimit`).
- **Health checks hold one TCP socket in reserve** for each address family, with
  its own descriptor and source port, and run on it when no other is to be had
  (`src/control.zig`). There is no setting for it.

**Why.** Cells were built against one service starving another. The starving
came from datagrams that waited: each kept one of the worker's relay buffers
until the kernel took it, so behind this host's own congested egress enough of
them left no listener, TCP or UDP, a buffer to receive into. The budgets
rationed those buffers. Without the wait nothing is left to ration. In the
request direction it takes 128 blocked flows to hold all 8,192 buffers, and
other services were then on time for 12 to 49 % of their probes; without the
wait for 100 %, with the same delivery at the backend (48 runs, Linux 6.18.68
and 6.12.115, arm64). In the reply direction the comparison of 2026-12-25 found
the other services as good as behind NGINX, and better than with a cell.

**The one benefit that nothing else gave** was a limit on one service's source
ports. A port rests for `udp_reuse_after` after its flow, so a flood of new
clients at one service leaves every other UDP service without ports, in two
processes and in NGINX without `limit_conn` alike. That needs a limit for a
listener, not a cell. A limit on flows alone does not do it, because the ports
of ended flows still rest; every flow has a port, so a limit on ports needs no
limit on flows beside it. In a check of the finished product with 120 automatic
ports, two workers and 2,000 new clients a second at one service, 21 of 21 new
clients of another UDP service were answered with `max_source_ports 50`, and 1
of 12 without. That shows that it works; it is no measurement of its cost.

**What the limit is.** One atomic counter for each limited listener, changed by
compare-and-exchange when a port is claimed, before its socket exists, and when
its socket is closed. The simplest form that is exact: no share for each worker,
which would refuse flows on one worker while another has room, and no batches.
It is not touched for a datagram of an open flow, nor for a listener without a
limit.

**One reserved socket is enough for the checks.** A cell held as many as it was
told to (#171). What that was for is that checks go on, and an outage or a
return is seen in bounded time, while Data or another program has every
descriptor or source port; that no result is guessed meanwhile; and that the
sockets are really held, not counted. One socket keeps all of it, because due
checks take turns on it, oldest first: between two turns of a backend lie at
most the longer of its `health_interval` and `health_timeout`, and the
`health_timeout` of every other checked backend of the address family, plus one
tick for each. With interval I, timeouts T and `health_fall` F, an outage is DOWN
within F x (max(I, T) + the others' T) + T. One
for each listener would shorten that to the listener's own backends, at up to
256 times the sockets and with pools, labels and a bound for the plan again.
What was lost is that independence: during such a shortage, and only then,
silent backends of one listener delay the checks of another.

**Removed with cells:** the declared objectives, which zl4 never verified; the
requirement that every worker starts for an enforced cell; and the movement of
UDP flows to another backend with the capacity reserved for it (#172, #173),
which had no caller in the product. Whether zl4 should ever move a flow is
undecided (#162). If a policy for that is approved, the movement is to be written
anew for it; what was learnt is in the history and in `docs/research/`.

**What this does not isolate.** The workers' connection and session slots, the
relay buffers against stalled TCP relays, the CPU, and the clients of one UDP
listener, who share its socket. The README says so under "What listeners
share". Separate processes remain the answer where that is not enough. A
burst beyond the send buffer is lost rather than late: the kernel's default
holds about 92 datagrams of 1,400 bytes, and a very small `sndbuf` drops nearly
every burst.

**Reopen when** a measured case needs one budget over several listeners, a
workload is shown to need UDP that waits, or services on one congested device
need shares of it. The counter's own cost, with several workers and many new
flows a second, is still to be measured; if it matters, the form of the counter
is open, its exactness and what it counts are not.

**Corrected 2026-12-26 (#182).** That cost had been measured, on an earlier
build on 6.18.68: arm64, five runs an arm, 15,000 new flows a second, CPU for a
flow without a limit and with one that never binds. One worker: 24.3 and 24.9
us. Two: 23.4 and 24.4. Four: 29.6 and 26.3. No difference beyond the runs' own
spread, so the counter stays as it is.
