# #190 follow-up: does the inherited listener implement the plan?

Process / Wire, z149-next, Linux 6.18.68-061868-generic aarch64, boot
`ee87f85e-cbb3-4693-b763-9cfcd5366afc`. This extends [the first #190
record](../2026-12-20-issue190/README.md). No #176 staging changes or release
qualification. Local integration `ec2db20` is an ancestor of both builds.

* RED `61d53048264e2bb850beea0107635185df54b225`, SHA-256
  `ebc58280bf2d6c678466d7322effdfc2d3e49b9af2c9026cbfeb71df13795dea`.
* Candidate `ad61f09a7b40d3dd00744585d4473c7877c155c6`, SHA-256
  `d85ce5654e02c05c6e8f7a05550c844b3e26099d4cca3356b0d19a077f2e97f8`.

## What failed and what changed

The [driver](../../../../test/wire/listener_withdrawal.py) passes a valid
IPv4 TCP listener on fd 3 and an IPv6 stream on fd 4. Both have distinct
requests queued **before exec**. On refusal the holder must itself accept
and answer both requests, the backend must see neither tag, and zl4 must
exit 2 with the relevant option named. The holder checks the second socket's
inode, listening state, protocol, `IPV6_V6ONLY` and `TCP_NODELAY` before and
after. All `borrow_unreadable_*` cases use a child-only seccomp rule for
`getsockopt(4, level, option, ...)`, independently exercised before exec;
only the selected read gets EPERM. The configuration explicitly says
`nodelay off` and the socket actually has it off.

| Input | [Baseline](red-queue/w190/rows.jsonl) | [Candidate](merged-ad61f09/w190/rows.jsonl) |
| --- | --- | --- |
| `[::]` with `IPV6_V6ONLY=1` (IPv4 probe refused) | candidate answered both tags | refused; holder answered both |
| listening MPTCP stream (`SO_PROTOCOL=262`) | candidate answered both | refused; holder answered both |
| denied `SO_PROTOCOL`, `IPV6_V6ONLY` or `TCP_NODELAY` | candidate answered both in each case | refused; holder answered both |
| denied `SO_TYPE`, `SO_DOMAIN` or `SO_ACCEPTCONN` | refused but misdiagnosed the socket | refused with the failed read named |
| dual-stack `[::]` and specific IPv6-only `[::1]` | both served | both served; `[::]` also relayed IPv4 |

The two records use the same Python driver (`14ae63f8…`). The first 3
vertical slices in `slices/` used one inherited socket and an owned second
port: `61d5304` → `fff9f90` (wildcard), `fff9f90` → `6c3df1e` (protocol),
`6c3df1e` → `3b65bb0` (option reads). The final two-queue control strengthens
that observation: a valid first socket must not serve even briefly.

## Other results and limits

* Withdrawal **21/21**, including idle, active, refused cancel and fatal,
  and [plan](merged-ad61f09/plan/rows.jsonl) **28/28**. `own_withdraw`
  actually bound a replacement UDP socket and completed a new TCP echo
  while the old TCP connection drained, independently of the log receipt.
  `borrow_active` completed the active request and the successor answered
  all eight racing clients and four late clients.
* [Control retirement](regress-ad61f09/retirement.jsonl), one round: six
  cases, zero violations or failed preconditions. `traffic` exchanged a UDP
  echo and stopped with one live session. `withhold` failed explicitly
  (exit 1); even at exit a replacement UDP bind was refused. This is a fatal
  path, **not** evidence of a pending UDP send during a normal withdrawal.
  `udp.reply` submits on the listener file with a session reference;
  `Worker.noteWithdrawn` checks descriptors and listener arms only. We did
  not force a reply to remain in flight at that point. Drain timing and UDP
  cutoff behavior are unchanged.
* [Claim suite](merged-ad61f09/claim/rows.jsonl) **15/16**. `other_port`
  exchanged exact traffic with stable tuples, but the runner killed the
  contender after its stop wait (`["killed", -9]`). The old strace runner
  picks its first child without checking identity. With only the test runner
  changed to the separate #174 pidfd version (`b85b06c`), the [same
  binary](regress-ad61f09/claim-pidfd/rows.jsonl) passed **16/16**;
  `other_port` identified both PIDs, signalled both with TERM and saw both
  exit 0. The original failure is retained; this does not prove its cause.
* [Unit suite](regress-ad61f09/unit.log): 35/35 build steps, 1339 passed,
  92 skipped. No other architecture or boot tested here. Full run scratch:
  `z149-next:/home/bread.guest/z167-lab/190cov-U6Bf0e/`.

## Replay

On the disposable guest hold `flock -x -w 1200 /tmp/zl4-167-timing.lock`
once around each build/run, with `ZL4_TIMING_LOCK=none` for the wire wrappers
inside that lock. Zig 0.17.0, native `zig build -j1 --release -Dcommit=<short-id>`.
Use the candidate's `test/wire/` wrappers, which put the proxy in a fresh
loopback namespace under a watchdog, non-root without capabilities. The
claim diagnostic alone uses `test/wire/` from `b85b06c`. In the locked shell:

```bash
export ZL4_TIMING_LOCK=none
bash test/wire/listener_withdrawal.sh "$red" red red-queue \
  borrow_{v6only,dual,v6_bound,mptcp} \
  borrow_unreadable_{so_type,so_domain,so_protocol,so_acceptconn,ipv6_v6only,tcp_nodelay}
bash test/wire/listener_withdrawal.sh "$candidate" green merged-ad61f09
bash test/wire/plan_wire.sh "$candidate" plan merged-ad61f09
bash test/wire/endpoint_claim.sh "$candidate" claim merged-ad61f09
WATCHDOG=240 bash test/wire/control_retirement.sh "$candidate" --rounds 1
```

The RED command is expected to return 1. Run `zig build test -j1 --release
--summary line` under the same lock in its own `timeout 900 unshare -n`
namespace with loopback up, dropping privileges with `setpriv` as in the
wire wrappers.
