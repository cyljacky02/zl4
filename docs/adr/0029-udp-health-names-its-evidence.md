# A UDP listener names its health check; refused datagrams count; DOWN moves established flows

`health on` in a `listen udp` block is refused at startup unless the block
says what its check is:

- `health_send <hex>`: that datagram is sent to each server's own address,
  and the server is up when a datagram comes back within `health_timeout`;
- or `check=host:port` on every server: a TCP connect to that address.

zl4 has no UDP check of its own to fall back on, and none that passes when
nothing comes back.

Two more rules make DOWN mean what an operator expects on UDP:

- ICMP errors for relayed datagrams count towards a server's ejection,
  whichever completion carries them, and only a check of the same port
  forgets them.
- A session whose backend has left the healthy set ends when its client next
  sends, and that datagram opens a session on a backend that is up.

The record is
[`docs/research/data/2026-12-18-udp-health/`](../research/data/2026-12-18-udp-health/README.md).
Every figure below is from the kernel floor, 6.12.115, unless it says
otherwise. The recommended kernel, 6.18.68, gave the same results for the
change.

## Why (#156)

The active check was a TCP connect whatever the listener's protocol. Of 40
new flows over two healthy UDP backends, 40 went to the one that also
accepted TCP, and the other was logged DOWN. With neither accepting TCP,
both were logged DOWN, the selector failed open, and `health on` did what
`health off` does.

Reproducing it showed that the probe was one of three faults.

| Fault | What was seen before this change |
|---|---|
| The check tested the wrong thing | 40 / 0 instead of 20 / 20 |
| The checker and the data path shared one failure run while testing different things | A UDP port closed while its TCP port stayed up: 8 of 17 flows unanswered and no DOWN line at a flow every 300 ms or so, because each passing TCP check cleared the run of refusals. 12 DOWN and 12 UP lines in 5 s at full rate. |
| DOWN moved only new flows | Over a veth pair, where ICMP errors are rate-limited as on a network: 100 established flows on a backend whose port closed, logged DOWN within 1 s; 6, 7, 10, 15 and 25 of them were answered again after 1, 2, 5, 10 and 20 s. With a backend that went silent: 0 of 100. |

## Decision 1: no check that passes on silence

The usual UDP check sends a datagram and passes unless an ICMP error comes
back. nginx's `health_check udp` is that by default, and before 1.11.7 it
required a `send` and an `expect`
([ngx_stream_upstream_hc_module](https://nginx.org/en/docs/stream/ngx_stream_upstream_hc_module.html)).
It was the first design considered here, and it is rejected on measurement.

One empty datagram on a connected socket, over a veth pair:

| The server's address | A plain socket learns |
|---|---|
| A port something is bound to and never answers | nothing |
| A port nothing is bound to | ECONNREFUSED at once |
| A port the firewall rejects | EHOSTUNREACH at once |
| A port the firewall drops | nothing |
| An address on the link that no host holds | nothing |
| An address the next hop has no route to | nothing |

Silence is four different states. And a refusal is not dependable either:
Linux sends a burst of about six ICMP errors and then one a second to each
destination. One probe a second at a closed port learned it was closed 10
times of 10 when alone, and 4 times of 10 while another socket sent 2,000
datagrams a second to the same port. A check that passes on silence would
readmit a dead backend exactly when traffic is hitting it. (One run of ten
probes each.)

So up has to mean an answer, and only the operator knows a datagram the
protocol always answers. Hence `health_send`. Its reply is not read: a
server that answers is up, and what it answered is the protocol's business.

**Considered and rejected:**
- *Refuse unless `check=`, and build no UDP probe.* The smallest honest
  design. It leaves a backend that speaks only UDP, the subject of #156, with
  no check at all.
- *`IP_RECVERR` on the probe socket.* It turns two of the silent rows into
  errors: EHOSTUNREACH for an address nobody holds, after 3.08 s, and
  ENETUNREACH for one with no route. With an answer required it adds nothing:
  those probes already fail by timing out.
- *Matching the reply.* A configurable framework for one more failure mode.

## Decision 2: refusals count, and only the same port forgets them

An ICMP error for a relayed datagram is the socket's pending error, and the
kernel gives it to whichever call comes next. In one run 10 of 13 arrived on
send completions, which counted for nothing. A firewall's
`icmp-host-prohibited` arrives as EHOSTUNREACH, and 20 of those in a row
ejected nothing. Now every error the kernel reports to a connected UDP socket
for an ICMP error counts, from either completion (`udp.zig` `isRefusal`):
ECONNREFUSED, EHOSTUNREACH, ENETUNREACH, EACCES (an IPv6 administrative
reject), EHOSTDOWN, ENONET, ENOPROTOOPT. EMSGSIZE does not: it reports the
path's MTU.

Only the checker puts a server back. A `health_send` answer, or a session's
first answer, ends a run of refusals. A passing TCP `check=` on a UDP
listener does not.

**What this does not fix.** With `check=` naming a TCP port that stays up
while the UDP port is dead, refusals take the server out and the passing
check puts it back, in turns. Each DOWN and UP line says what decided it, so
the log shows the cause. How much traffic that saves depends on the timings:

| Check form, UDP port dead, TCP port up | Flows unanswered |
|---|---|
| Default timings, a flow every 0.3 s for 30 s: refusals eject (this change) | 15 of 94 |
| The same, refusals not counted (the rule a reviewer proposed; throwaway build) | 42 of 84 |
| The same, the build before this change | 17 of 93 |
| Default timings, a flow every 2 s for 30 s: this change; refusals not counted; before | 6 of 15; 7 of 15; 7 of 15 |
| `health_interval 200ms`, a flow every 0.3 s or so for 5 s: this change | 7 or 8 of 17 over three runs |
| The same, the build before this change | 8 of 17 |

At default timings and the fast pace the server is out for most of each
cycle, and ejecting loses about a third of what not ejecting does. When
flows are further apart than the server stays out, at the slow pace or at a
200 ms interval, it is back before the next flow arrives and nothing is
saved. Against the
build before this change there is no difference at the fast pace: that build
ejected there too. When the TCP port closes with the UDP port, as when the
process dies, ejecting on refusals lost 3 of 98 flows and waiting for the
check 11 of 95. Single runs each. Damping the flap was considered and not built:
the configuration is wrong, and `health_send` is the remedy.

## Decision 3: a DOWN backend loses its established flows

A TCP connection to a dead backend ends by itself. A UDP session does not:
every datagram from its client restarts its idle timer. So when a client's
datagram finds its session's backend out of the worker's healthy view, the
session is closed and the datagram opens a new one. Envoy's UDP proxy
documents the same behaviour
([UDP proxy](https://www.envoyproxy.io/docs/envoy/latest/configuration/listeners/udp_filters/udp_proxy)).

It is done on the client's next datagram, not by sweeping sessions when the
state changes, so a flow whose client sent nothing while its backend was
DOWN is left alone. The cost per datagram is one load of the group's version,
which only a health change writes. While every backend is down the view
holds them all and nothing moves.

Over the same veth pair, with backends that accept no TCP and
`health_send`: after the port closed, 100 of 100 flows were answered again
within 1 s (before: 6). After the backend went silent, 0 were at 1 s and 100
of 100 by 5 s in every run made, once two probes a second apart had gone
unanswered (before: 0 at 20 s).

**The cost of a wrong DOWN, measured.** A wrong DOWN costs live flows their
backend, and a protocol with state there starts again on another. There is no
knob. One way to a wrong DOWN is new with `health_send`: a backend that has
more datagrams than it can serve drops probes with the rest, and
`health_fall` of them in a row mark it DOWN though it is alive.

Two backends, 100 established flows sending 400 datagrams a second in all,
`health_interval 1s`, `health_fall 3`, and 60 s of overload
(`udp_overload.py`). Datagrams answered:

| During the overload | Sessions move (this change) | Sessions stay (a throwaway build) |
|---|---|---|
| One backend can serve under a third of its share; the other has room | 92% | 63% |
| Both overloaded: together they can serve about two thirds of the load | 66% until the first wrong DOWN, about 33% after it | 66% throughout |
| Where the 100 flows are once the overload has ended | all on one backend, in every run | 50 and 50 |

- With room elsewhere, moving is what an operator wants.
- With every backend overloaded, the first wrong DOWN puts every flow on the
  other backend. That one then fails its probes, while the first, now idle,
  passes them and comes back, and the flows go from one to the other every
  few seconds: each moved five or six times in 45 s in one run. At any moment
  one backend is serving them all. When the first wrong DOWN comes is chance,
  after 15 s of overload in one run and 50 s in another, so the 60 s averaged
  43% and 62%.
- When the overload ends, both backends pass their probes and are UP within
  seconds. The flows do not go back: they stay where the last move left them
  until they end, because nothing rebalances an established flow.

A second throwaway build, in which a session moves at most once in its life,
was run as a diagnostic. It kept the gain in the first row (93%). In the
second the flows changed places once and then stayed: 59% and 63% over the 60
s in two runs, ending 50 and 50. It gives up moving a flow whose second
backend then dies. It is not adopted: whether to bound the move, and how, is
open.

Single runs unless two figures are given. Each backend is a process that
sleeps for every datagram it serves, which comes out about 15% under the
capacity it is set to.

The owner accepted this cost on 2026-12-18 before it was measured
(`docs/agents/decisions.md`), and asked for the measurement before merging.
With these figures it is in front of the owner again.

## What an existing configuration sees

- A TCP listener: no change.
- A UDP listener without `health`: no change, except that every ICMP error
  now ends its session and is counted in `zl4_udp_refused` instead of
  `zl4_io_errors`.
- A UDP listener with `health on` (or `health_interval`, which turns it on)
  and `check=` on every server: starts as before. Refusals and moved flows as
  above.
- A UDP listener with `health on` and a server without `check=`: **refused
  at startup**, with a message that names both remedies. Until now it either
  ejected healthy backends or, with every backend refusing TCP, ran as
  `health off` while logging every backend DOWN.

## Reopen when

- A protocol needs a reply told apart from an error reply: that is reply
  matching.
- A one-way protocol (syslog, statsd) needs health without a TCP port beside
  it. Nothing sound is known for it; ejection on refusal alone has no
  dependable way back.
- Moving flows on DOWN breaks a deployment that a silent backend would not
  have: then it needs a knob, and its default.
