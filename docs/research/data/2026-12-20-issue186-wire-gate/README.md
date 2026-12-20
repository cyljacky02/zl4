# #186: whole datagrams and reply identity, gate runs

The gate is [`test/wire/udp_reply_identity.*`](../../../../test/wire/udp_reply_identity.md).
It runs the real binary unprivileged in fresh anonymous namespaces and judges it
by independent peers only. Builds:

| Name | What | Role |
|---|---|---|
| `6b446b5` | integration tip at the final merge (adds #174, #188) | the applicable baseline at the end |
| `dfde24a` | integration tip at the first merge (#168, #189, #192 in) | the baseline during runs 2–3 |
| `dba2290` | integration start (= main `77d1c36` plus removal of agent skills, same `src/`) | the baseline the slice started from |
| `293dd2f` | #164 head (wildcard UDP answers from the reached address) | the wildcard candidate, tested separately, not merged |
| `trial` | `293dd2f` + the pinned one-line [`wildcard-mode.patch`](wildcard-mode.patch) (c24d70a): no `SOCK_NONBLOCK` on wildcard UDP listener sockets | a diagnostic, not a change on this branch |

```bash
python3 -B derive.py                       # recounts every figure below: a consistency check, not a product test
python3 lab/summarize.py run3/6.12.115/out/*.jsonl.gz
shasum -a 256 -c SHA256SUMS
```

`lab/` holds the scripts: `prepare.sh` (host, repo root: source trees and the
gate in a new directory), `guest-build.sh` (`-j1`, under the lab's exclusive
lock), `full.sh` (the gate's self-test, then every build: `wire,refusal`, then
`pressure`, one exclusive lock per step), `summarize.py`.

## Machines and identity

| Kernel | `uname -v` | boot_id | Guest |
|---|---|---|---|
| `6.12.115+deb13.1-cloud-arm64` (Kernel floor pin) | `#1 SMP Debian 6.12.115-2 (2026-11-01)` | `7d8c4f7b-e26b-4c53-a16b-7c985cfe129b` | Lima `z156-floor`, Debian 13, 4 vCPU, aarch64, Python 3.13.5 |
| `6.18.68-061868-generic` | `#202612141042` | `ee87f85e-cbb3-4693-b763-9cfcd5366afc` | Lima `z149-next`, Ubuntu 26.04, 4 vCPU, aarch64, Python 3.14.4 |

Zig 0.17.0, `zig build --release -Dcommit=<name>` in the guest (`build-*.log`).
Every gate run checked the binary's digest against `-V`, the kernel release and
the boot id before testing; the proxy ran as uid 501 with no supplementary
groups. Digests reproduce the pinned prior record (c24d70a
`udp-contracts/logs/binaries-*.txt`) byte for byte where it has one:

| Build | 6.12.115 | 6.18.68 |
|---|---|---|
| `77d1c36` (run1 build log only) | `d6ee6d54…` = prior | `0023f58f…` = prior |
| `6b446b5` | `1c9ffb47…` | `c62ace62…` |
| `dfde24a` | `31762bea…` | `b05eb0a1…` |
| `dba2290` | `ef22ea5c…` | `a3c79362…` |
| `293dd2f` | `ef03c112…` = prior | `2d917ad7…` = prior |
| `trial` | `f56d086f…` = prior | `c68e9304…` = prior |

## Runs, all kept

| Run | Gate (`udp_reply_identity.py`) | Kernels | Note |
|---|---|---|---|
| `run1/` | `0d5daaa9…` at `f06888a` (then named `bench/wire/udp_gate.py`) | both | `dba2290`, `293dd2f`, `trial`; built `-j2` |
| `run2/` | `e4e02435…` at `638383d` | both | adds `dfde24a`; on 6.12.115 two shaped `bound` rows are **invalid** (one early `bufs_held` sample, 142 and 247, below 256); 6.18.68 ran while that guest was in memory reclaim (load ≈ 35), all its rows valid |
| `run3/` | `f2bd5077…` at `258c0ed` | 6.12.115 | the precondition takes the most held over 300 ms; binaries copied from run2 (same digests) |
| `run4/` | `f2bd5077…` (unchanged) | both | only the new integration tip `6b446b5`, built `-j1`; self-test not repeated (`SELFTEST=0`) |

`sch_tbf` was already loaded on both guests when shaped rows ran; the gate
checks that and never loads it.

## Result (latest valid run per kernel and build: run4 for `6b446b5`, run3 on 6.12.115 and run2 on 6.18.68 for the rest; run1 agrees)

| Build | wire + refusal, .115 | pressure, .115 | wire + refusal, .68 | pressure, .68 |
|---|---|---|---|---|
| `6b446b5` | **fail** 148 / 691 | **fail** (vip) | **fail** 148 / 691 | **fail** (vip) |
| `dfde24a` | **fail** 148 / 691 | **fail** (vip) | **fail** 148 / 691 | **fail** (vip) |
| `dba2290` | **fail** 148 / 691 | **fail** (vip) | **fail** 148 / 691 | **fail** (vip) |
| `293dd2f` | pass 691 | **fail** small, vip, defaults | pass 691 | pass 24 |
| `trial` | pass 691 | pass 24 | pass 691 | pass 24 |
| reference relay | pass (self-test) | — | pass (self-test) | — |

**Baselines (`6b446b5`, `dfde24a`, `dba2290`), wire.** Identical outcomes. Every failure is
a wildcard listener answering from the route's address instead of the one
reached (#149): `0.0.0.0` reached at the VIP, the other interface or AnyIP
replies from `10.9.0.1`; `[::]` reached at `fd00:9::1`, `fd00:8::1` or AnyIP
replies from `fd00:9::100`; a mapped VIP from `10.9.0.1`; `fe80::1` from the
interface's own link-local address; the persistent client gets 9 of 15 replies
per round from the wrong address. All 118 `reply.exact` failures reached the
right socket with the wrong source; the 30 `reply.delivered` failures are
connected clients, whose kernel discards such a reply. Every bound listener
(IPv4, IPv6, mapped, scoped) and the sibling pass every check, sizes included.
Requests and replies of every size, empty to exact limit, arrived whole;
over-limit datagrams (limit+1 and the IP maximum) arrived nowhere in either
direction, the session worked afterwards, and `zl4_udp_oversized` matched.

**Baselines, pressure.** `small`, `bound` and `defaults` deliver everything,
shaped or not. `vip` fails both arms: one client reaching six VIPs is one
session, replies come from the primary (0/324 exact), and shaped it sheds 257 at
intake. The gate judges that by the replies instead of calling it invalid.

**#164 head (`293dd2f`).** Passes the whole wire matrix on both kernels, with
declared request limits 4,024 (`0.0.0.0`) and 3,984 (`[::]`,
`[::ffff:0.0.0.0]`). On the exact 6.12.115 boot it loses shaped replies, every
loss accounted as an `io_error`, and the gate fails it:

| 6.12.115, `293dd2f`, exact / offered (`io_errors`) | run1 | run2 | run3 |
|---|---|---|---|
| small, no-pressure control | 324 / 324 (0) | 324 / 324 (0) | 324 / 324 (0) |
| small, shaped | **257 / 324 (67)** | **257 / 324 (67)** | **257 / 324 (67)** |
| vip, shaped | **257 / 324 (67)** | **257 / 324 (67)** | **257 / 324 (67)** |
| bound, shaped | 324 / 324 (0) | 324 / 324 (0) | 324 / 324 (0) |
| defaults, shaped | **6,394 / 7,680 (1,286)** | **6,361 / 7,680 (1,319)** | **6,240 / 7,680 (1,440)** |

No qdisc drops in any shaped row. This reproduces the pinned
comparison (257/324, 6,452/7,680) with the same executables. The same source
passes every row on 6.18.68, which contains `bdc350ddbcbe` (stable 6.18.66,
6.12.120); 6.12.115 does not.

**`trial`** passes every row on both kernels, in every run.

**The gate's own controls** (`run*/*/selftest/`). The independent reference
relay passed `wire` and `refusal` in every run on both kernels. Each plant
failed with exit 1 for its reason: `truncate` (a prefix), `wrong-source`,
`wrong-recipient`, `duplicate`, `foreign`, `drop-counted` (every tenth reply
dropped *and* counted), `prefix-request` (over-limit request forwarded cut to
the limit). Real binaries add two: the baselines (wrong source) and `293dd2f`
on 6.12.115 (missing with reconciled counters).

## Recorded, not judged

- Group traffic (#165): with 2 workers each broadcast, limited broadcast,
  `224.0.0.1` or `ff02::1` datagram reached the backend twice, every build.
- Listener retention (#142): right after a clean exit the control listener's
  port is still bound (`EADDRINUSE`) on `dba2290`, `293dd2f` and `trial`, both
  kernels; on `dfde24a` and `6b446b5` it is free. Which integrated change did that is not
  established here. One observation per run.
- UDP `proxy_protocol` v1 and v2: refused, exit 2, port left free (#150).

## Gaps

- **CI's kernel pins are not covered.** CI requires 6.12.115 and 6.18.60.
  6.18.60 predates `bdc350ddbcbe` like 6.12.115; 6.18.68 contains it. A green
  6.18.68 row cannot stand in for 6.18.60, and nothing here ran on it. Nothing
  ran on x86_64, the release target.
- One aarch64 guest per kernel; the rows are outcomes, not rates.
- Pressure: one worker, IPv4, needs `sch_tbf` loaded beforehand. Not exercised:
  VRF, TPROXY, real NICs, TCP wire semantics (other #167 slices).
- The gate is not in the #192 release manifest or CI: that is a policy change,
  out of scope here.
- Product: the integration tip `6b446b5` fails #149's rows; `293dd2f` fails the
  6.12.115 pressure rows. `trial` passes both, but that change belongs on
  #164's branch, which this work did not touch.
