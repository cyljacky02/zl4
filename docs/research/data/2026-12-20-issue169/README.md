# #169: local failures are not backend failures (Process / Wire record)

Driver: [`test/wire/health_evidence.py`](../../../../test/wire/health_evidence.py),
launcher `test/wire/run-health-evidence.sh`. Each row is a fresh network
namespace with only `lo` and a 32-port automatic range (40000-40031) set
inside it; root only makes the namespace, the driver and zl4 run as uid 501
with no capabilities and `no_new_privs`, under `timeout 90s` and the guest's
exclusive timing lock. Backends are real loopback sockets; their own accept
(TCP) or receipt (UDP) counts are the witness for whether a probe left the
host, compared against zl4's `/metrics` and log. Each row directory holds the
row JSON (every check with its detail), the zl4 log and `identity.txt`
(kernel, boot id, binary, driver and launcher digests). `binaries.sha256` per
guest lists every binary built there. Nothing was rented; no NIC or Issue 77
work; no guest-global change.

| Guest | Kernel | Boot id |
|---|---|---|
| `z149-next` | 6.18.68-061868-generic (recommended line) | `ee87f85e-cbb3-4693-b763-9cfcd5366afc` |
| `z156-floor` | 6.12.115+deb13.1-cloud-arm64 (kernel floor) | `7d8c4f7b-e26b-4c53-a16b-7c985cfe129b` |

Zig 0.17.0, `zig build --release -Dcommit=<rev>`, built in the guest that ran
it. Binaries differ per guest (target is the native kernel).

## Scenarios

- `evidence` (both server orders): A answers, B is silent (full accept
  queue, an unanswered SYN is the precondition), C answers but the harness
  holds every automatic source port towards C (TCP ports are per
  destination, so only C's probe is unissuable; the precondition is the
  kernel's own EADDRNOTAVAIL after a second with no port freeing). Six
  client connections go through the proxy during that window. Then release,
  B starts answering (rise), A refuses (fall), all refuse (fail-open), A
  answers again (recovery).
- `descriptors`: zl4 runs with `RLIMIT_NOFILE` 40 (96 before the
  integration merge); UDP filler flows take every descriptor (precondition:
  `/proc/<pid>/fd` at the limit for more than two probe rounds).
- `sendres`: the one emulated shortage. A seccomp user-notification
  supervisor makes zl4's `connect(2)` fail with ENOBUFS while on. zl4's data
  path connects through io_uring, which seccomp does not see, so only the
  checker is affected; the supervisor's own count of refused calls is
  recorded.
- `udp` (#162 candidate only): `health_send`, A answers, B silent, every
  automatic UDP port bound by the harness (precondition: autobind EAGAIN),
  then rise, fall, fail-open, recovery against the named peers. The
  candidate is not merged; its source is kept as a patch on published
  `91636a3` in [`native-udp-162/`](native-udp-162/README.md).

The freshness bound is `2 x health_interval + health_timeout` (600 ms
here). Stale is reported, never acted on.

## Results

| Build | Where | evidence ABC / CBA | descriptors | sendres | udp |
|---|---|---|---|---|---|
| `dba2290` baseline | both | FAIL: responding C logged DOWN with no probe reaching it (log, both orders, both kernels) | FAIL: no false DOWN, but no evidence, reason or staleness anywhere | FAIL: responding A logged DOWN | n/a |
| `91636a3` stock #162 | both (descriptors: recommended only) | FAIL: same false DOWN of C | FAIL: no evidence | FAIL: same false DOWN of A | FAIL: no false DOWN (sendto reports EAGAIN, already unknown), no evidence |
| `226486f` fix | both | PASS | PASS | PASS | n/a |
| `97f9315` fix merged with integration `13c692a` | floor | PASS | FAIL then PASS after two driver fixes, see below | PASS | n/a |
| `db506a0` final (fmt only vs `97f9315`) | recommended | PASS | PASS | PASS | n/a |
| `d2ea54c` final merged with integration `c28b730` | recommended | PASS | PASS | PASS | n/a |
| `2fb48ca` fix on #162 | both | PASS | PASS | PASS | PASS |
| `695b76f` same, fmt only | floor | PASS | PASS | PASS (`out-c695b76f-sendres`) | PASS |

Directories: `z149-next/out-baseline-r4`, `out-c226486f`, `out-cdb506a0`,
`out-cd2ea54c`, `out-stock-91636a3{,-tcp}`, `out-c2fb48ca`; `z156-floor/out-baseline`,
`out-c226486f`, `out-c97f9315`, `out-c97f9315-desc-r3`, `out-stock-91636a3`,
`out-c2fb48ca`, `out-c695b76f`.

The `91636a3` binary built on z149-next is byte-identical
(`6594d25c...`) to the one the 2026-12-20 cell record pinned, an
independent identity check of that build.

## Negative controls

- The tests fail on both unfixed builds (table above).
- `mut-freshen` (an unknown refreshes the result time): `evidence` and
  `sendres` fail on "age not reset, stale" and the stale/fresh log lines
  (`z149-next/out-mut-freshen`).
- `mut-passive` (a locally refused data-path connect votes again): `evidence`
  fails with C DOWN after the six client connections
  (`z156-floor/out-mut-passive`).
- The rise and fall peer-count checks pass on the baseline, so they do not
  fail by construction.

## Preserved failed attempts

- `z149-next/out-baseline-r1/evidence-*.json` are empty: the driver could
  not serialise bytes in a detail; `-r2` and `-r4` are the reruns. `-r2`
  evidence also hit a harness bug (ports released by the harness stayed
  excluded from C's probe count).
- `out-wip1`: an uncommitted build; rise counted one probe because the
  driver read the UP line before B saw the probe end. Fixed in the driver.
- `z156-floor/out-c97f9315/descriptors-AB`: after #168 a UDP flow needs a
  source port, so 96 descriptors were unreachable through 32 ports (the
  precondition check failed it). `out-c97f9315-desc40`: the fill stopped
  while a probe held the last two descriptors. Both are driver faults,
  caught by the precondition checks; `-desc-r3` passes and the baseline
  still fails there (`out-baseline-desc40`, `-desc-r3`).
- `z156-floor/out-c695b76f/sendres-AB.json` is empty: the outer `timeout`
  expired while the row waited for the shared timing lock.

## Unit suites

`unit-tests.txt` per guest: `zig build test` exit 0 on every listed
revision (35/35 steps). The "failed command" lines in those logs are the
suites' expected stderr, present on the baseline too.

## Not shown

Single runs per row on two arm64 VMs; no x86_64. No real send-buffer
shortage (emulated). TCP checks only on main: a successful TCP check is
labelled `transport="tcp"`, and only the #162 candidate has a UDP check.
The 256-probe batch limit (#161) and probe scheduling under data overload
are other slices.
