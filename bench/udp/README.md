# UDP: bursts, and floods of new flows

Two programs that ask one question each and print one JSON row a run. Both want
root on a Linux guest of their own; they work in network namespaces they make
and remove, and change nothing else. A machine that is busy with something else
moves the delays, much less the losses. Nothing here is an acceptance run.

- `burst.py ARM BINARY down|up RATE_MBIT N [flows=] [sndbuf=] [rcvbuf=] [secs=]
  [load=] [qdisc=]`: bursts of N datagrams of 1,200 bytes through a proxy whose
  own egress has RATE_MBIT, replies (`down`) or requests (`up`). Loss, goodput,
  delay (p50 to p99.9), exact CPU time, memory. `load=1.5` is lasting overload.
  It chose the default `sndbuf` of a UDP listener.
- `newflows.py BINARY WORKERS LIMIT RATE [SECONDS] [SENDERS]`: RATE new clients
  a second at one UDP listener, with `max_source_ports LIMIT` (0: none), beside
  an established flow there and one on another listener. CPU for a flow, delay
  of the established flows, and the most source ports in use by the proxy's own
  count and by the kernel's.
