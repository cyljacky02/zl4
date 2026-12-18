# kernel=6.12.115+deb13.1-cloud-arm64

## Part 1: what a wildcard socket learns about each datagram

### v4 socket

| Sent to | Client as seen | Control messages, in order |
|---|---|---|
| unicast, primary `10.9.0.1` | 10.7.0.2 | IP_PKTINFO(if=ha spec_dst=10.9.0.1 addr=10.9.0.1) |
| unicast, secondary (VIP) `10.9.0.100` | 10.7.0.2 | IP_PKTINFO(if=ha spec_dst=10.9.0.100 addr=10.9.0.100) |
| unicast, arrives on net B, route back on net A `10.8.0.1` | 10.7.0.2 | IP_PKTINFO(if=hb spec_dst=10.8.0.1 addr=10.8.0.1) |
| unicast, AnyIP prefix `10.99.0.7` | 10.7.0.2 | IP_PKTINFO(if=ha spec_dst=10.99.0.7 addr=10.99.0.7) |
| limited broadcast `255.255.255.255` | 10.9.0.254 | IP_PKTINFO(if=ha spec_dst=10.9.0.1 addr=255.255.255.255) |
| subnet broadcast `10.9.0.255` | 10.9.0.254 | IP_PKTINFO(if=ha spec_dst=10.9.0.1 addr=10.9.0.255) |
| multicast `239.1.2.3` | 10.9.0.254 | IP_PKTINFO(if=ha spec_dst=10.9.0.1 addr=239.1.2.3) |
| multicast, all hosts `224.0.0.1` | 10.9.0.254 | IP_PKTINFO(if=ha spec_dst=10.9.0.1 addr=224.0.0.1) |

### v6 socket, RECVPKTINFO

| Sent to | Client as seen | Control messages, in order |
|---|---|---|
| unicast, primary `10.9.0.1` | ::ffff:10.7.0.2 | IPV6_PKTINFO(addr=::ffff:10.9.0.1 if=ha) |
| unicast, secondary (VIP) `10.9.0.100` | ::ffff:10.7.0.2 | IPV6_PKTINFO(addr=::ffff:10.9.0.100 if=ha) |
| unicast, arrives on net B, route back on net A `10.8.0.1` | ::ffff:10.7.0.2 | IPV6_PKTINFO(addr=::ffff:10.8.0.1 if=hb) |
| unicast, AnyIP prefix `10.99.0.7` | ::ffff:10.7.0.2 | IPV6_PKTINFO(addr=::ffff:10.99.0.7 if=ha) |
| limited broadcast `255.255.255.255` | ::ffff:10.9.0.254 | IPV6_PKTINFO(addr=::ffff:255.255.255.255 if=ha) |
| subnet broadcast `10.9.0.255` | ::ffff:10.9.0.254 | IPV6_PKTINFO(addr=::ffff:10.9.0.255 if=ha) |
| multicast `239.1.2.3` | not delivered | |
| multicast, all hosts `224.0.0.1` | not delivered | |
| unicast, first address `fd00:9::1` | fd00:7::2 | IPV6_PKTINFO(addr=fd00:9::1 if=ha) |
| unicast, second address `fd00:9::100` | fd00:7::2 | IPV6_PKTINFO(addr=fd00:9::100 if=ha) |
| unicast, arrives on net B, route back on net A `fd00:8::1` | fd00:7::2 | IPV6_PKTINFO(addr=fd00:8::1 if=hb) |
| unicast, AnyIP prefix `fd00:99::7` | fd00:7::2 | IPV6_PKTINFO(addr=fd00:99::7 if=ha) |
| link-local `fe80::b0d4:59ff:fe3c:84f0` | fe80::1cd6:ecff:fe3f:388c%ha | IPV6_PKTINFO(addr=fe80::b0d4:59ff:fe3c:84f0 if=ha) |
| link-local, from a client with a global source `fe80::b0d4:59ff:fe3c:84f0` | fd00:9::254 | IPV6_PKTINFO(addr=fe80::b0d4:59ff:fe3c:84f0 if=ha) |
| multicast `ff02::1234` | fe80::1cd6:ecff:fe3f:388c%ha | IPV6_PKTINFO(addr=ff02::1234 if=ha) |
| multicast, all nodes `ff02::1` | fe80::1cd6:ecff:fe3f:388c%ha | IPV6_PKTINFO(addr=ff02::1 if=ha) |

### v6 socket, RECVPKTINFO+IP_PKTINFO

| Sent to | Client as seen | Control messages, in order |
|---|---|---|
| unicast, primary `10.9.0.1` | ::ffff:10.7.0.2 | IPV6_PKTINFO(addr=::ffff:10.9.0.1 if=ha); IP_PKTINFO(if=ha spec_dst=10.9.0.1 addr=10.9.0.1) |
| unicast, secondary (VIP) `10.9.0.100` | ::ffff:10.7.0.2 | IPV6_PKTINFO(addr=::ffff:10.9.0.100 if=ha); IP_PKTINFO(if=ha spec_dst=10.9.0.100 addr=10.9.0.100) |
| unicast, arrives on net B, route back on net A `10.8.0.1` | ::ffff:10.7.0.2 | IPV6_PKTINFO(addr=::ffff:10.8.0.1 if=hb); IP_PKTINFO(if=hb spec_dst=10.8.0.1 addr=10.8.0.1) |
| unicast, AnyIP prefix `10.99.0.7` | ::ffff:10.7.0.2 | IPV6_PKTINFO(addr=::ffff:10.99.0.7 if=ha); IP_PKTINFO(if=ha spec_dst=10.99.0.7 addr=10.99.0.7) |
| limited broadcast `255.255.255.255` | ::ffff:10.9.0.254 | IPV6_PKTINFO(addr=::ffff:255.255.255.255 if=ha); IP_PKTINFO(if=ha spec_dst=10.9.0.1 addr=255.255.255.255) |
| subnet broadcast `10.9.0.255` | ::ffff:10.9.0.254 | IPV6_PKTINFO(addr=::ffff:10.9.0.255 if=ha); IP_PKTINFO(if=ha spec_dst=10.9.0.1 addr=10.9.0.255) |
| multicast `239.1.2.3` | not delivered | |
| multicast, all hosts `224.0.0.1` | not delivered | |
| unicast, first address `fd00:9::1` | fd00:7::2 | IPV6_PKTINFO(addr=fd00:9::1 if=ha) |
| unicast, second address `fd00:9::100` | fd00:7::2 | IPV6_PKTINFO(addr=fd00:9::100 if=ha) |
| unicast, arrives on net B, route back on net A `fd00:8::1` | fd00:7::2 | IPV6_PKTINFO(addr=fd00:8::1 if=hb) |
| unicast, AnyIP prefix `fd00:99::7` | fd00:7::2 | IPV6_PKTINFO(addr=fd00:99::7 if=ha) |
| link-local `fe80::b0d4:59ff:fe3c:84f0` | fe80::1cd6:ecff:fe3f:388c%ha | IPV6_PKTINFO(addr=fe80::b0d4:59ff:fe3c:84f0 if=ha) |
| link-local, from a client with a global source `fe80::b0d4:59ff:fe3c:84f0` | fd00:9::254 | IPV6_PKTINFO(addr=fe80::b0d4:59ff:fe3c:84f0 if=ha) |
| multicast `ff02::1234` | fe80::1cd6:ecff:fe3f:388c%ha | IPV6_PKTINFO(addr=ff02::1234 if=ha) |
| multicast, all nodes `ff02::1` | fe80::1cd6:ecff:fe3f:388c%ha | IPV6_PKTINFO(addr=ff02::1 if=ha) |

### Control space: does one message fit a buffer of exactly its length?

| Socket | Datagram | Control buffer | Got |
|---|---|---|---|
| v4 socket | to `10.9.0.100` | 28 bytes | IP_PKTINFO(if=ha spec_dst=10.9.0.100 addr=10.9.0.100) |
| v4 socket | to `10.9.0.100` | 32 bytes | IP_PKTINFO(if=ha spec_dst=10.9.0.100 addr=10.9.0.100) |
| v6 socket, RECVPKTINFO | to `fd00:9::100` | 36 bytes | IPV6_PKTINFO(addr=fd00:9::100 if=ha) |
| v6 socket, RECVPKTINFO | to `fd00:9::100` | 40 bytes | IPV6_PKTINFO(addr=fd00:9::100 if=ha) |
| v6 socket, RECVPKTINFO | to `10.9.0.100` | 36 bytes | IPV6_PKTINFO(addr=::ffff:10.9.0.100 if=ha) |
| v6 socket, RECVPKTINFO | to `10.9.0.100` | 40 bytes | IPV6_PKTINFO(addr=::ffff:10.9.0.100 if=ha) |
| v6 socket, RECVPKTINFO+IP_PKTINFO | to `10.9.0.100` | 36 bytes | IPV6_PKTINFO(addr=::ffff:10.9.0.100 if=ha) **MSG_CTRUNC** |
| v6 socket, RECVPKTINFO+IP_PKTINFO | to `10.9.0.100` | 40 bytes | IPV6_PKTINFO(addr=::ffff:10.9.0.100 if=ha) **MSG_CTRUNC** |
| v6 socket, RECVPKTINFO+IP_PKTINFO | to `10.9.0.100` | 64 bytes | IPV6_PKTINFO(addr=::ffff:10.9.0.100 if=ha); IP_PKTINFO cut to 8 of 12 bytes **MSG_CTRUNC** |
| v6 socket, RECVPKTINFO+IP_PKTINFO | to `10.9.0.100` | 68 bytes | IPV6_PKTINFO(addr=::ffff:10.9.0.100 if=ha); IP_PKTINFO(if=ha spec_dst=10.9.0.100 addr=10.9.0.100) |
| v6 socket, RECVPKTINFO+IP_PKTINFO | to `10.9.0.100` | 72 bytes | IPV6_PKTINFO(addr=::ffff:10.9.0.100 if=ha); IP_PKTINFO(if=ha spec_dst=10.9.0.100 addr=10.9.0.100) |

## Part 2: the source address the client saw, for each way of answering

### v4 socket

| Sent to | no control message (today) | source = spec_dst, ifindex 0 | source = header destination, ifindex 0 | source = spec_dst, arrival ifindex |
|---|---|---|---|---|
| unicast, primary `10.9.0.1` | 10.9.0.1 | 10.9.0.1 | 10.9.0.1 | 10.9.0.1 |
| unicast, secondary (VIP) `10.9.0.100` | 10.9.0.1 | 10.9.0.100 | 10.9.0.100 | 10.9.0.100 |
| unicast, arrives on net B, route back on net A `10.8.0.1` | 10.9.0.1 | 10.8.0.1 | 10.8.0.1 | LOST |
| unicast, AnyIP prefix `10.99.0.7` | 10.9.0.1 | 10.99.0.7 | 10.99.0.7 | 10.99.0.7 |
| limited broadcast `255.255.255.255` | 10.9.0.1 | 10.9.0.1 | EINVAL | 10.9.0.1 |
| subnet broadcast `10.9.0.255` | 10.9.0.1 | 10.9.0.1 | ENETUNREACH | 10.9.0.1 |
| multicast `239.1.2.3` | 10.9.0.1 | 10.9.0.1 | EINVAL | 10.9.0.1 |
| multicast, all hosts `224.0.0.1` | 10.9.0.1 | 10.9.0.1 | EINVAL | 10.9.0.1 |

### v6 socket, RECVPKTINFO

| Sent to | no control message (today) | IPV6_PKTINFO source = destination, ifindex 0 | IPV6_PKTINFO source = destination, arrival ifindex |
|---|---|---|---|
| unicast, primary `10.9.0.1` | 10.9.0.1 | 10.9.0.1 | 10.9.0.1 |
| unicast, secondary (VIP) `10.9.0.100` | 10.9.0.1 | 10.9.0.100 | 10.9.0.100 |
| unicast, arrives on net B, route back on net A `10.8.0.1` | 10.9.0.1 | 10.8.0.1 | LOST |
| unicast, AnyIP prefix `10.99.0.7` | 10.9.0.1 | 10.99.0.7 | 10.99.0.7 |
| limited broadcast `255.255.255.255` | 10.9.0.1 | EINVAL | EINVAL |
| subnet broadcast `10.9.0.255` | 10.9.0.1 | ENETUNREACH | ENETUNREACH |
| unicast, first address `fd00:9::1` | fd00:9::100 | fd00:9::1 | fd00:9::1 |
| unicast, second address `fd00:9::100` | fd00:9::100 | fd00:9::100 | fd00:9::100 |
| unicast, arrives on net B, route back on net A `fd00:8::1` | fd00:9::100 | fd00:8::1 | fd00:8::1 |
| unicast, AnyIP prefix `fd00:99::7` | fd00:9::100 | EINVAL | EINVAL |
| link-local `fe80::b0d4:59ff:fe3c:84f0` | fe80::b0d4:59ff:fe3c:84f0%ra | fe80::b0d4:59ff:fe3c:84f0%ra | fe80::b0d4:59ff:fe3c:84f0%ra |
| link-local, from a client with a global source `fe80::b0d4:59ff:fe3c:84f0` | fd00:9::100 | EINVAL | fe80::b0d4:59ff:fe3c:84f0%ra |
| multicast `ff02::1234` | fe80::b0d4:59ff:fe3c:84f0%ra | EINVAL | EINVAL |
| multicast, all nodes `ff02::1` | fe80::b0d4:59ff:fe3c:84f0%ra | EINVAL | EINVAL |

### v6 socket, RECVPKTINFO+IP_PKTINFO

| Sent to | no control message (today) | IPV6_PKTINFO source = destination, ifindex 0 | IPV6_PKTINFO source = destination, arrival ifindex | IP_PKTINFO source = spec_dst, ifindex 0 | IPV6_PKTINFO source = mapped spec_dst, ifindex 0 |
|---|---|---|---|---|---|
| unicast, primary `10.9.0.1` | 10.9.0.1 | 10.9.0.1 | 10.9.0.1 | 10.9.0.1 | 10.9.0.1 |
| unicast, secondary (VIP) `10.9.0.100` | 10.9.0.1 | 10.9.0.100 | 10.9.0.100 | 10.9.0.100 | 10.9.0.100 |
| unicast, arrives on net B, route back on net A `10.8.0.1` | 10.9.0.1 | 10.8.0.1 | LOST | 10.8.0.1 | 10.8.0.1 |
| unicast, AnyIP prefix `10.99.0.7` | 10.9.0.1 | 10.99.0.7 | 10.99.0.7 | 10.99.0.7 | 10.99.0.7 |
| limited broadcast `255.255.255.255` | 10.9.0.1 | EINVAL | EINVAL | 10.9.0.1 | 10.9.0.1 |
| subnet broadcast `10.9.0.255` | 10.9.0.1 | ENETUNREACH | ENETUNREACH | 10.9.0.1 | 10.9.0.1 |

### v6 socket, RECVPKTINFO+IP_FREEBIND

| Sent to | no control message (today) | IPV6_PKTINFO source = destination, ifindex 0 | IPV6_PKTINFO source = destination, arrival ifindex |
|---|---|---|---|
| unicast, first address `fd00:9::1` | fd00:9::100 | fd00:9::1 | fd00:9::1 |
| unicast, second address `fd00:9::100` | fd00:9::100 | fd00:9::100 | fd00:9::100 |
| unicast, arrives on net B, route back on net A `fd00:8::1` | fd00:9::100 | fd00:8::1 | fd00:8::1 |
| unicast, AnyIP prefix `fd00:99::7` | fd00:9::100 | fd00:99::7 | fd00:99::7 |
| link-local `fe80::b0d4:59ff:fe3c:84f0` | fe80::b0d4:59ff:fe3c:84f0%ra | fe80::b0d4:59ff:fe3c:84f0%ra | fe80::b0d4:59ff:fe3c:84f0%ra |
| link-local, from a client with a global source `fe80::b0d4:59ff:fe3c:84f0` | fd00:9::100 | EINVAL | fe80::b0d4:59ff:fe3c:84f0%ra |
| multicast `ff02::1234` | fe80::b0d4:59ff:fe3c:84f0%ra | LOST | LOST |
| multicast, all nodes `ff02::1` | fe80::b0d4:59ff:fe3c:84f0%ra | LOST | LOST |

## Part 3: the address is removed from the host, then named as the source

| Socket | Source named | Result |
|---|---|---|
| v4 socket | `10.9.0.100` after `ip addr del 10.9.0.100/24 dev ha` | ENETUNREACH |
| v6 socket, RECVPKTINFO | `fd00:9::100` after `ip -6 addr del fd00:9::100/64 dev ha` | EINVAL |
| v6 socket, RECVPKTINFO+IP_FREEBIND | `fd00:9::100` after `ip -6 addr del fd00:9::100/64 dev ha` | sent; client saw fd00:9::100 |

