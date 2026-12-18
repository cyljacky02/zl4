# kernel=6.12.115+deb13.1-cloud-arm64

| Router's reverse-path filter | Listener | Client sent to | Connected client, first request after the flush | Second request |
|---|---|---|---|---|
| off | `0.0.0.0` | `10.9.0.100` | received | received |
| off | `0.0.0.0` | `10.8.0.1` | received | received |
| off | `0.0.0.0` | `10.99.0.7` | received | received |
| off | `[::]` | `fd00:9::1` | received | received |
| off | `[::]` | `fd00:8::1` | received | received |
| off | `[::]` | `fd00:99::7` | received | received |
| strict | `0.0.0.0` | `10.9.0.100` | received | received |
| strict | `0.0.0.0` | `10.8.0.1` | TIMEOUT | TIMEOUT |
| strict | `0.0.0.0` | `10.99.0.7` | received | received |
| strict | `[::]` | `fd00:9::1` | received | received |
| strict | `[::]` | `fd00:8::1` | received | received |
| strict | `[::]` | `fd00:99::7` | received | received |

`udp_sessions_opened=24 udp_packets_down=24 udp_dropped=0 io_errors=0`
