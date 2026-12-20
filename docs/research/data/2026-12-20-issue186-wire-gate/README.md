# #186: whole datagrams and reply identity, first gate runs

The gate is [`bench/wire/`](../../../../bench/wire/README.md), committed as
`f06888a` (`udp_gate.py` SHA-256 `0d5daaa9…`, recorded in every run). The
builds are the integration baseline `dba2290` (= main `77d1c36` plus the removal
of agent skills, identical `src/`), the #164 head `293dd2f`, and `trial`:
`293dd2f` with the pinned one-line `wildcard-mode.patch` from c24d70a (clear
`SOCK_NONBLOCK` on wildcard UDP listener sockets only). `trial` is a
diagnostic, **not** a change on this branch, and #164 was not merged.

```bash
python3 -B derive.py     # in this directory: recounts every figure below (a consistency check, not a product test)
python3 ../../../../bench/wire/summarize.py 6.12.115/out/*.jsonl.gz
```

## Machines and builds

| Directory | Kernel (`uname -r`, version) | boot_id | Guest |
|---|---|---|---|
| `6.12.115/` | `6.12.115+deb13.1-cloud-arm64` `#1 SMP Debian 6.12.115-2 (2026-11-01)` | `7d8c4f7b-e26b-4c53-a16b-7c985cfe129b` | Lima `z156-floor`, Debian 13, 4 vCPU, aarch64, Python 3.13.5 |
| `6.18.68/` | `6.18.68-061868-generic` `#202612141042` | `ee87f85e-cbb3-4693-b763-9cfcd5366afc` | Lima `z149-next`, Ubuntu 26.04, 4 vCPU, aarch64, Python 3.14.4 |

Zig 0.17.0, `zig build --release -Dcommit=<name> -j2` in the guest
(`build-*.log`; that run also built `77d1c36`, and applied the patch in the
guest on .68 and on the host on .115). Executable SHA-256s reproduce the
pinned prior record byte for byte (c24d70a `udp-contracts/logs/binaries-*.txt`):

| Build | 6.12.115 | 6.18.68 |
|---|---|---|
| `77d1c36` | `d6ee6d54…` = prior | `0023f58f…` = prior |
| `dba2290` | `ef22ea5c…` | `a3c79362…` |
| `293dd2f` | `ef03c112…` = prior | `2d917ad7…` = prior |
| `trial` | `f56d086f…` = prior | `c68e9304…` = prior |

Each gate run checked the digest's version string, kernel release and boot id
before testing. The proxy ran as uid 501 with no supplementary groups. Every
run used fresh anonymous namespaces under `sudo -n timeout 900 unshare -n` and
the lab's exclusive lock. `sch_tbf` was already loaded on both guests when the
shaped rows ran; the gate checks that and does not load it.

## Result

| Build | wire + refusal, 6.12.115 | pressure, 6.12.115 | wire + refusal, 6.18.68 | pressure, 6.18.68 |
|---|---|---|---|---|
| `dba2290` | **fail** 148 / 691 | **fail** (vip) | **fail** 148 / 691 | **fail** (vip) |
| `293dd2f` | pass 691 | **fail** small, vip, defaults | pass 691 | pass 24 |
| `trial` | pass 691 | pass 24 | pass 691 | pass 24 |
| reference relay | pass (selftest) | not run | pass (selftest) | not run |

**Baseline (`dba2290`), wire.** Every failure is a wildcard listener answering
from the route's address instead of the one reached (#149): `0.0.0.0` reached at
the VIP, the other interface or AnyIP replies from `10.9.0.1`; `[::]` reached at
`fd00:9::1`, `fd00:8::1` or AnyIP replies from `fd00:9::100`; a mapped VIP from
`10.9.0.1`; link-local `fe80::1` from the interface's own link-local address;
the persistent client gets 9 of 15 replies per round from the wrong address.
All 118 `reply.exact` failures reached the right socket with the wrong
source; the 30 `reply.delivered` failures are connected clients, whose kernel
discards such a reply. Every bound listener (IPv4, IPv6, mapped, scoped) and
the sibling pass all their checks (47 each, 14 for the sibling), sizes
included. Requests of every size, empty to exact-limit, arrived whole at the
backend on every listener; over-limit datagrams arrived nowhere in either
direction, the session worked afterwards, and `zl4_udp_oversized` matched the
drops.

**Baseline, pressure.** `small`, `bound` and `defaults` deliver everything,
shaped or not. `vip` fails in both arms: one client reaching six VIPs is one
session, replies leave from the primary (0/324 exact), and shaped it also
sheds 257 at intake (`zl4_udp_dropped`). Not a matched control for #164; the
gate judges it by the replies rather than calling it invalid.

**#164 head (`293dd2f`).** Passes the whole wire matrix on both kernels: the
wildcard reply identity is fixed, with declared request limits 4,024
(`0.0.0.0`) and 3,984 (`[::]`, `[::ffff:0.0.0.0]`). On the exact 6.12.115
boot it loses replies under pressure, and every loss is accounted as an
`io_error`; the gate fails it anyway:

| 6.12.115, `293dd2f` | exact / offered | `io_errors` | `bufs_held` sampled | qdisc drops |
|---|---|---|---|---|
| small, no-pressure control | 324 / 324 | 0 | 0 | — |
| small, shaped | **257 / 324** | 67 | 321 | 0 |
| vip, shaped | **257 / 324** | 67 | 321 | 0 |
| bound, shaped | 324 / 324 | 0 | 321 | 0 |
| defaults, shaped | **6,394 / 7,680** | 1,286 | 7,536 | 0 |

This reproduces the pinned comparison (prior: 257/324, 6,452/7,680) with the
same executables. The same source passes every pressure row on 6.18.68.

**`trial`** passes everything on both kernels.

**The gate's own controls** (`*/selftest/`). The independent reference relay
passed all of `wire` and `refusal` on both kernels. Each plant failed with exit
1 for its reason: `truncate` (a prefix), `wrong-source`, `wrong-recipient`,
`duplicate`, `foreign`, `drop-counted` (every tenth reply dropped *and*
counted), `prefix-request` (over-limit request forwarded truncated). Real
binaries supply two more: baseline (wrong source) and `293dd2f` on 6.12.115
(missing with reconciled counters).

## Recorded, not judged

- Group traffic (#165): with 2 workers, a broadcast, limited broadcast,
  `224.0.0.1` or `ff02::1` datagram reached the backend twice, on every build.
- Listener retention (#142): right after a clean exit, the control listener's
  port was still in use (`EADDRINUSE`) on every build and both kernels.
- UDP `proxy_protocol` v1 and v2: refused with exit 2 on every build (#150).

## Gaps

- **CI's kernel pins are not covered.** 6.18.68 contains `bdc350ddbcbe`
  (stable 6.18.66); CI's 6.18.60 does not, like 6.12.115. A green 6.18.68 run
  cannot stand in for 6.18.60, and nothing here ran on it. No x86_64 run.
- One aarch64 guest per kernel, one gate run per build and phase: these are
  outcomes, not rates.
- Pressure uses one worker and IPv4 only; the shaped rows need `sch_tbf`
  loaded beforehand. Not exercised: VRF, TPROXY, real NICs, TCP wire semantics
  (other #167 slices).
- The gate is not wired into CI: it needs root for namespace setup, and CI
  policy was out of scope.
- Product: the baseline fails #149; `293dd2f` fails the 6.12.115 pressure
  rows. `trial` shows a candidate that passes both, but that change belongs to
  #164's branch and has not been made there.
