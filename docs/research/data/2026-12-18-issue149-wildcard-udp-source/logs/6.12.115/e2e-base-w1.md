# kernel=6.12.115+deb13.1-cloud-arm64  zl4 1.0.0-beta.1 (base)  workers=1

    [info ]     datagrams are relayed whole up to 4052 bytes from clients and 4096 from servers; longer ones are dropped and counted in zl4_udp_oversized (`buffer_size 65k` has room for any UDP datagram)
    [info ]     bound to the wildcard: a reply leaves from the address the route to the client selects, not necessarily the one the client sent to. On a host with several addresses, listen on each address instead
    [info ]     datagrams are relayed whole up to 4052 bytes from clients and 4096 from servers; longer ones are dropped and counted in zl4_udp_oversized (`buffer_size 65k` has room for any UDP datagram)
    [info ]     bound to the wildcard: a reply leaves from the address the route to the client selects, not necessarily the one the client sent to. On a host with several addresses, listen on each address instead
    [info ]     datagrams are relayed whole up to 4052 bytes from clients and 4096 from servers; longer ones are dropped and counted in zl4_udp_oversized (`buffer_size 65k` has room for any UDP datagram)
    [info ]     datagrams are relayed whole up to 4052 bytes from clients and 4096 from servers; longer ones are dropped and counted in zl4_udp_oversized (`buffer_size 65k` has room for any UDP datagram)
    [info ]     bound to the wildcard: a reply leaves from the address the route to the client selects, not necessarily the one the client sent to. On a host with several addresses, listen on each address instead
    [info ]     datagrams are relayed whole up to 4052 bytes from clients and 4096 from servers; longer ones are dropped and counted in zl4_udp_oversized (`buffer_size 65k` has room for any UDP datagram)
    [info ]     bound to the wildcard: a reply leaves from the address the route to the client selects, not necessarily the one the client sent to. On a host with several addresses, listen on each address instead

## Part 1: each listener, each kind of destination

| Listener | Sent to | Reply came from | Connected client |
|---|---|---|---|
| `0.0.0.0` | unicast, primary `10.9.0.1` | 10.9.0.1 | received |
| `0.0.0.0` | unicast, secondary (VIP) `10.9.0.100` | 10.9.0.1 | TIMEOUT |
| `0.0.0.0` | unicast, arrives on net B, route back on net A `10.8.0.1` | 10.9.0.1 | TIMEOUT |
| `0.0.0.0` | unicast, AnyIP prefix `10.99.0.7` | 10.9.0.1 | TIMEOUT |
| `0.0.0.0` | limited broadcast `255.255.255.255` | 10.9.0.1 | (a group: nothing to connect to) |
| `0.0.0.0` | subnet broadcast `10.9.0.255` | 10.9.0.1 | (a group: nothing to connect to) |
| `0.0.0.0` | multicast `239.1.2.3` | 10.9.0.1 | (a group: nothing to connect to) |
| `0.0.0.0` | multicast, all hosts `224.0.0.1` | 10.9.0.1 | (a group: nothing to connect to) |
| `[::]` | unicast, primary `10.9.0.1` | 10.9.0.1 | received |
| `[::]` | unicast, secondary (VIP) `10.9.0.100` | 10.9.0.1 | TIMEOUT |
| `[::]` | unicast, arrives on net B, route back on net A `10.8.0.1` | 10.9.0.1 | TIMEOUT |
| `[::]` | unicast, AnyIP prefix `10.99.0.7` | 10.9.0.1 | TIMEOUT |
| `[::]` | limited broadcast `255.255.255.255` | 10.9.0.1 | (a group: nothing to connect to) |
| `[::]` | subnet broadcast `10.9.0.255` | 10.9.0.1 | (a group: nothing to connect to) |
| `[::]` | multicast `239.1.2.3` | nothing | (a group: nothing to connect to) |
| `[::]` | multicast, all hosts `224.0.0.1` | nothing | (a group: nothing to connect to) |
| `[::]` | unicast, first address `fd00:9::1` | fd00:9::100 | TIMEOUT |
| `[::]` | unicast, second address `fd00:9::100` | fd00:9::100 | received |
| `[::]` | unicast, arrives on net B, route back on net A `fd00:8::1` | fd00:9::100 | TIMEOUT |
| `[::]` | unicast, AnyIP prefix `fd00:99::7` | fd00:9::100 | TIMEOUT |
| `[::]` | link-local `fe80::8ca:24ff:fe84:7852` | fe80::8ca:24ff:fe84:7852%ra | received |
| `[::]` | link-local, from a client with a global source `fe80::8ca:24ff:fe84:7852` | fd00:9::100 | TIMEOUT |
| `[::]` | multicast `ff02::1234` | fe80::8ca:24ff:fe84:7852%ra | (a group: nothing to connect to) |
| `[::]` | multicast, all nodes `ff02::1` | fe80::8ca:24ff:fe84:7852%ra | (a group: nothing to connect to) |
| `10.9.0.100` | unicast, secondary (VIP) `10.9.0.100` | 10.9.0.100 | received |

`udp_sessions_opened=38 udp_packets_down=38 udp_dropped=0 io_errors=0`

## Part 2: one client socket, two of the host's addresses

| Listener | Request sent to | Answered from | Proxy's upstream port |
|---|---|---|---|
| `0.0.0.0` | `10.9.0.1` | 10.9.0.1 | 54860 |
| `0.0.0.0` | `10.9.0.100` | 10.9.0.1 | 54860 |
| `[::]` | `fd00:9::1` | fd00:9::100 | 58514 |
| `[::]` | `fd00:9::100` | fd00:9::100 | 58514 |

## Part 3: 5 rounds of 64 connected clients per destination, 1 workers

Each client is a new socket, so a new session, and sends one request. The counters are zl4's own, for this row.

| Listener | Sent to | Clients answered | Sessions opened | Replies sent | dropped | io_errors | Receive errors at clients | Clients sharing a port |
|---|---|---|---|---|---|---|---|---|
| `0.0.0.0` | `10.9.0.1` | 320 of 320 | 319 | 320 | 0 | 0 | none | 0 |
| `0.0.0.0` | `10.9.0.100` | 0 of 320 | 317 | 320 | 0 | 0 | none | 0 |
| `0.0.0.0` | `10.8.0.1` | 0 of 320 | 315 | 320 | 0 | 0 | none | 0 |
| `[::]` | `fd00:9::1` | 0 of 320 | 318 | 320 | 0 | 0 | none | 0 |
| `[::]` | `10.9.0.100` | 0 of 320 | 320 | 320 | 0 | 0 | none | 0 |

## Part 4: 40 replies of 1200 bytes through a 64 kbit/s link and the smallest send buffer

The send buffer holds two such datagrams while the link holds them, so most of the sends wait in the ring.
Each client's socket is connected, so what it counts came from the address it sent to. In the last row
two clients, each at another of the host's addresses, are answered at once through the one socket.

| Clients connected to | Replies sent to each | Arrived at each | Order of arrival | Seconds | dropped | io_errors |
|---|---|---|---|---|---|---|
| `10.9.0.1` | 40 | 40 | 0 1 2 39 38 3 4 37 36 5 6 35 34 7 8 33 32 9 10 31 30 11 12 29 28 13 14 27 26 15 16 25 24 17 18 23 22 19 20 21 | 6.0 | 0 | 0 |
| `10.9.0.100` | 40 | 0 | as sent | 0.0 | 0 | 0 |
| `10.9.0.1`, `10.9.0.100` | 40 | 40, 0 | not as sent, and not the same for both | 9.6 | 0 | 0 |

## Part 5: rules in front of the proxy

| Rule on the host | Client sent to | Reply came from | Connected client |
|---|---|---|---|
| DNAT to the first address, `10.9.0.1` | `10.66.0.1` | 10.66.0.1 | received |
| DNAT to the second address, `10.9.0.100` | `10.66.0.2` | 10.9.0.1 | TIMEOUT |
| TPROXY to a listener with `transparent on`, same port | `10.55.0.9` | 10.9.0.1 | TIMEOUT |

`udp_sessions_opened=1639 udp_packets_down=1808 udp_dropped=0 io_errors=0`

## Part 6: the address is removed while a reply to it is still owed

The backend answers one second after the request. The address goes in between.

| Listener | Address | Reply | io_errors, before and after |
|---|---|---|---|
| `0.0.0.0` | `10.9.0.100`, then `ip addr del 10.9.0.100/24 dev ha` | arrived from 10.9.0.1 | 0, 0 |
| `[::]` | `fd00:9::100`, then `ip -6 addr del fd00:9::100/64 dev ha` | arrived from fd00:9::1 | 0, 0 |

zl4 still running at the end: yes; exit status after SIGTERM: 0
