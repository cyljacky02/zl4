# #171: a cell's Control minimum, held under UDP data saturation (Process / Wire record)

Branch `cyljacky02/issue-171-control-capacity`, cut from local integration
`3d823c3` (#168, #170 included), merged with integration `3b53574` (#182) in
`c1f7c02`. Final tested product commit: **`82aa1d7`**. Nothing was pushed,
merged to integration, run in CI or rented; no NIC or Issue 77 work; no
guest-global change. `python3 -B check.py` recounts every row below and exits
0 only if each is as stated.

Follow-up on branch `cyljacky02/issue-171-local-resources` (local
integration `3b53574` + `fdbc689`): the local resource ordering and the
stats accept, final product commit **`05ae888`**; see
[Local resources follow-up](#local-resources-follow-up-05ae888) and
`python3 -B ownership/check.py`.

## What changed

* `cell <name> { protect control  min_checks N }` declares the cell's Control
  minimum: N health checks at once per address family its checks use. No
  default, no spare: without `min_checks` nothing changes.
* `src/control.zig`: before any worker serves (since `05ae888`: after the
  listeners and the stats endpoint are bound), zl4 **acquires** the slots. Each
  is one TCP socket held for the run, bound by number to a port found free by
  `bind(0)`: a descriptor in the process's table and a port in the
  namespace's automatic range that only this cell's checks use. A funded check
  connects from a free slot and returns it with `connect(AF_UNSPEC)` (a reset,
  no `TIME_WAIT`; the socket, descriptor and port stay held). What could not be
  acquired is logged with its reason and asked for again every 50 ms; a funded
  target with no slot spends its turn as an unknown with that reason (#169).
  At stop every slot is returned and closed; the log gives `granted` and
  `returned`.
* `src/health.zig`: the #170 scheduler is unchanged for unfunded listeners
  (oldest first, one in-flight check kept per listener, interruptible, late
  and undated looks as before); funded targets draw on their cell's slots with
  the same per-listener reservation. Requested slots count against the
  global cap of 256 checks in flight; unfunded listeners share the remainder.
* `src/plan.zig` refuses `min_checks` without `protect control`, with no
  `health on` listener in the cell, below the cell's checked listeners, or
  above what the checker keeps in flight. `/metrics`: `zl4_control_slots`
  (`requested`, `acquired`, `in_use`), `zl4_control_unavailable`,
  `zl4_control_granted`, `zl4_control_returned`,
  `zl4_control_acquire_refused`. README "Control capacity for checks".

## Seams and the RED

Process / Wire is the acceptance seam:
[`test/wire/control_capacity.py`](../../../../test/wire/control_capacity.py)
with `control_capacity.sh` (each row a fresh netns with only `lo`, driver and
zl4 as uid 501 with no capabilities and `no_new_privs`, `timeout 120 s`).
Plan / Admission (`plan.zig` tests through `config.parse`, `compile` and the
`Control.acquire` startup uses) is supporting; those tests were written with
the code, not run RED first. Worker Dispatch is untouched (the data path did
not change).

Rows `scenario:order:range:mode`:

* `saturate`: A and B answer; UDP data flows from clients outside the range
  fill zl4's descriptor table (soft `RLIMIT_NOFILE` lowered by `prlimit` to
  the table + 8), a further flow is refused, and another process binds every
  free automatic TCP port. Precondition checked against the kernel (a fresh
  `connect` gets `EADDRNOTAVAIL`) and `/proc/<pid>/fd`. Then a 2 s window, an
  outage of B (full accept queue), its recovery, a reconciliation of
  granted/returned/in-use against the peers' own accepts, release of all
  pressure (a new flow is echoed by the same pid), and SIGTERM.
* `shortfall`: the other process holds every automatic TCP port **before**
  zl4 starts; it gives one port back, then all.
* `order` AB/BA (declaration order), `range` `small` (40000-40031) or
  `actual` (the namespace default 32768-60999, the guests' own range; the
  holder binds 28,230 ports, 28,228 in unfunded rows, where the checks'
  `TIME_WAIT` tuples are not its to take), `mode` `funded` (`min_checks 2`),
  `unfunded` (`protect control` alone: the counterexample, which must starve)
  or `enforced` (funded, in a cell that also opts into #182's budgets, none
  binding).

The witness of a check is the peer's own accept of a connection that ends
without data; zl4's `/metrics`, log and sock_diag (`ss -tanBe`) are compared
against it. While data holds every descriptor the stats endpoint cannot
accept either, so a funded row lends it one descriptor per scrape
(`scrape_full`) and an unfunded row does not scrape in the window.

## Lab

| Guest | Kernel | Boot id |
|---|---|---|
| `z149-next` | 6.18.68-061868-generic | `ee87f85e-cbb3-4693-b763-9cfcd5366afc` |
| `z156-floor` | 6.12.115+deb13.1-cloud-arm64 | `7d8c4f7b-e26b-4c53-a16b-7c985cfe129b` |

Zig 0.17.0, `zig build --release -Dcommit=<rev> -j1`, built on the guest
that ran it, in a unique persistent `~/z167-lab/171-<label>-<time>-<pid>`.
Every session (build, rows, suites) was one hold of `flock -x -w 1200
/tmp/zl4-167-timing.lock`; inner launchers got `ZL4_TIMING_LOCK=none` or a
private dummy lock. Disk and memory are recorded per run (`identity.txt`).
`host-run.sh <vm> <label> <rev> <suites> [rows]` reproduces a session from a
clean checkout (`BASELINE_REV=` adds a baseline build in the same hold;
`TREE_TGZ=` runs a prepared tree such as a mutant).

## Results

| Build | Guest | funded / enforced | unfunded (counterexample) | shortfall | #170 turns | #169 evidence | unit | #182 lane / regress |
|---|---|---|---|---|---|---|---|---|
| `711658b` = `3d823c3` src + driver (RED) | both | FAIL 4/4 | starves 4/4 | FAIL 4/4 | | | | |
| `3d823c3` baseline, same session as `69aadc9` | floor | FAIL 4/4 | starves 4/4 | FAIL 4/4 | | | | |
| `69aadc9` fix | both | PASS 4/4 | starves 4/4 | PASS 4/4 | 11/11 | 4/4 | exit 0 | |
| `3b53574` latest integration (#182), baseline | both | FAIL 6/6 | starves 4/4 | FAIL 4/4 | | | | |
| **`82aa1d7`** = fix merged with `3b53574` | both | **PASS 6/6** | **starves 4/4** | **PASS 4/4** | **11/11** | **4/4** | **exit 0** | **exit 0 / exit 0** |

A baseline fails a funded row because it refuses `min_checks` (unknown
directive); the same baseline's unfunded rows show what that costs.

Final binaries: `79f1e6e4...811c` (z149-next), `e4dba207...c418` (z156-floor);
baselines `e525a64d...5b85`, `447096f2...197` (`identity.txt`).

Under saturation, funded vs unfunded (every final row, both kernels):

| Witness | unfunded | funded |
|---|---|---|
| checks each peer accepted in the 2 s window | 0 | 8 |
| longest gap without a check at a peer | the whole window | 251-253 ms (interval 250) |
| log | `not issued: no descriptor`, `stale` for both | nothing not issued |
| outage of B under pressure | not observable | DOWN 170-403 ms after it went silent (fall 2), a fresh fail; A keeps its checks |
| recovery of B under pressure | | UP after 2 answered checks |
| ledger | | `granted - returned == in_use`, granted >= peer-witnessed checks; at stop `returned 2 of 2 ... granted == returned` |
| OS | | exactly the two held ports in the range are zl4's (sock_diag), the holder got `EADDRINUSE` on them |

`shortfall`: with no port to acquire, the log says `holds 0 of 2 check
slots ... no source port`, `/metrics` `acquired 0`, `unavailable
source_port`; neither peer receives a check, both are unknown `source_port`
and stale, no pass, fail or DOWN. One port back: `holds 1 of 2`, zl4 itself
holds that port (sock_diag) and both peers are checked through it (at least
3 each in 1.5 s). All back: `holds 2 of 2`, fresh passes.

Composition with #182: the `enforced` rows run the same funded cell with
`guarantee enforced`, `overload shed`, `max_flows 64`, `max_pending 64`;
they pass, and #182's own lane and regression lane pass on the merged tree
(`*/171-final-*/budget-lane.txt`, `budget-regress.txt`, `budget/`).

## Negative controls

* Every funded row fails on `3d823c3` and on `3b53574`; every unfunded row
  reproduces the starvation on them and on the fix (the protection comes
  from the declaration, not from anything else in the build).
* Mutants of `69aadc9` (`mutants/*.diff`, `make.sh`), each failing the rows
  built to catch it on z156-floor:
  * `fresh`: slots acquired and reported but never used (funded targets get
    fresh sockets): both saturate rows, 0 checks in the window.
  * `close`: a returned slot is closed and re-acquired instead of kept: both
    saturate rows (the log says `holds 0 of 2 ... no descriptor`, or `no
    source port` once the holder took the freed port; B never goes DOWN).
  * `noretry`: what the start could not acquire is never asked for again:
    both shortfall rows (`holds 1 of 2` never comes).

## Lab adapter: native UDP checks (#162 held), for #173

#162 stays held and is not merged. To exercise UDP source ports (where data
and checks share one namespace) and late answers, a **separate local
adapter** ports #162's `health_send` semantics onto the #170 scheduler and
funds them with held UDP slots. It is a patch, not product:

* [`adapter/udp-adapter-45ed233-on-82aa1d7.diff`](adapter/udp-adapter-45ed233-on-82aa1d7.diff)
  (`src/` and the adapter's own driver `test/wire/control_capacity_udp.{py,sh}`),
  sha256 `1c1523d4a3c0c87c035d8517ac3a600fa46b59eb3ad1582497d4459bf3c78f54`.
* Semantics kept from #162: `health_send <hex>` on a UDP listener with
  `health on`; the datagram goes to the server's own address from a socket
  connected to it; any datagram back by the deadline is a pass, an ICMP error
  a fail, nothing a fail. #170 honesty kept: a datagram seen only after the
  deadline is an undated unknown, never a pass or fail. Not ported: #162's
  `check=` rules, passive-health and movement changes.
* Funded UDP slots: datagram sockets bound to held UDP ports; on reuse the
  slot is connected to the target and anything queued is drained and counted
  `zl4_health_late_replies` against the server it came from. Because an
  answer's bytes cannot say which check it answers, a slot whose check of a
  target went unanswered is **quarantined** for that target for one freshness
  bound (`2 x interval + timeout`); the target uses another slot or waits.
  A late answer slower than that bound can still be taken for a newer check.

Recipe (any later product commit whose `src/` and `test/wire` equal
`82aa1d7`'s applies it the same way):

```bash
git worktree add --detach ../zl4-171-adapter 82aa1d7
cd ../zl4-171-adapter
git apply --index <this record>/adapter/udp-adapter-45ed233-on-82aa1d7.diff
git write-tree   # ef9f2b727db177a786b0ec67d5416f7e67343212 (tree of 45ed233)
git commit -qm 'LAB ADAPTER #171'      # then, from the record checkout:
TREE_TGZ=<git archive of that commit> bash docs/research/data/2026-12-20-issue171/host-run.sh <vm> <label> <rev> adapter [rows]
```

Rows `ports:AB|BA:small|actual:funded|unfunded`, `late:AB|BA:small:funded`,
`late:AB:small:unfunded`. `ports`: another process holds every free UDP
port but 6, data flows take those, a new flow is refused (`source`). `late`:
B answers each check 300 ms late (timeout 100 ms, interval 250 ms) while
short data flows churn through 3 free ports.

| Adapter `45ed233` | z149-next | z156-floor |
|---|---|---|
| ports funded (4 rows): each peer >= 6 checks in 2 s, every check from a held slot port (peer vs sock_diag), outage/recovery, ledger | PASS | PASS |
| ports unfunded (4): no check leaves, unknown `source_port`, stale | starves | starves |
| late funded AB/BA: false passes for B / data clients given `f00d` / late answers counted | 0 / 0 / 14-15 | 0 / 0 / 15 |
| late unfunded (diagnostic) | precondition missed (1 check of B), 2 passes for B | 2 data clients received `f00d` |

What the adapter found, preserved:

* Held #162 semantics (fresh autobind socket per check) hand late check
  answers to **data clients**: the check's port is freed at its deadline,
  a data flow to the same backend takes it, and the late `f00d` matches that
  flow's connected tuple. Seen in 4 of 6 unfunded late rows (2-3 clients
  each, both kernels). A held slot never frees its port, so it cannot happen
  there (0 in every funded row).
* A held UDP slot reused without quarantine takes a late answer for the next
  check on the same tuple: adapter `8fff9ad` (before
  [`adapter/quarantine-cb39c0e.diff`](adapter/quarantine-cb39c0e.diff)) gave
  B **21 passes** while it only ever answered late
  (`z149-next/171-ad1-*/out-adapter/late-AB-small-funded.json`).

## Local resources follow-up (05ae888)

Branch `cyljacky02/issue-171-local-resources`, from local integration
`3b53574` with `fdbc689` merged (`082fff4`'s record, the mixed/wait
ownership rows and `fdbc689`'s `src/health.zig` scheduling change). Local
only: nothing pushed, no CI, no spend, no guest-global change, no NIC or
Issue 77 work, no new default.

### What changed

* `src/main.zig`, `src/control.zig`: `Control.init` allocates the pools
  before staging (the only fallible part); `Control.acquire` takes the slots
  after `Workers.stage` has bound every listener and `metrics.Server.bind`
  the stats endpoint, before the checker starts and before any worker
  serves. A slot's `bind(0)` can no longer be handed a port the plan binds:
  the kernel gives out only ports no socket holds. Before, the slots were
  acquired first, and the kernel could hand a slot the listener's port (the
  start then failed, `bind: ADDRINUSE`, `fatal: NoWorkers`) or the stats
  port (`stats endpoint disabled: cannot bind`).
* `src/metrics.zig`: the stats endpoint is bound on main (`Server.bind`) and
  served on its thread (`Server.run`). An accept refused for a persistent
  reason (anything but `EAGAIN`, `EINTR`, `ECONNABORTED`) pauses 10 ms,
  doubling to 500 ms, in 50 ms steps between looks at the stop flag; the
  first accept that works ends the episode. One `warn` per episode, one
  `info` when accepts work again. Before, `poll` kept reporting the queued
  client and the thread spun on `EMFILE`.
* `src/plan.zig`: the `resources acquired:` line says it is taken after the
  listeners and any stats endpoint are bound (it now counts the stats
  descriptor). The Plan / Admission test splits `init` from `acquire`.
* README: when slots are acquired, and what the stats endpoint does without
  a descriptor.

### Seams and the RED

Process / Wire, [`test/wire/control_ownership.py`](../../../../test/wire/control_ownership.py)
through [`ownership/run.sh`](ownership/run.sh): each row a fresh netns with
only `lo`, range 40000-40031, driver and zl4 as uid 501 with no capabilities
and `no_new_privs`, `timeout 15 s`; the whole session (build, unit, rows) one
hold of `flock -x -w 1200 /tmp/zl4-167-timing.lock`, `-j1`. The driver's own
clients bind source ports 62300-62399, outside the range.

* `precede-listener`: another program binds every automatic TCP port but
  40010; the funded cell's TCP listener is on 40010, stats outside. Expected:
  zl4 starts, sock_diag (`ss -tlnp`) shows zl4's pid on the listener and the
  stats port, `/metrics` says `acquired 0`, `unavailable source_port`. Three
  ports are then freed: zl4 holds 2 of 2 on two of them, never a plan port,
  the backend witnesses checks only from those ports, and a relay through the
  listener reaches the backend from the third.
* `precede-stats`: the same with the stats endpoint on 40011.
* `precede-both`: listener 40010, stats 40011, and 40012/40013 free: the
  slots must be 40012 and 40013 from the start.
* `stats-emfile`: soft `RLIMIT_NOFILE` lowered to 3 with a scrape queued;
  zl4's CPU (all threads, `/proc/<pid>/task/*/stat`) over 1 s must be under
  0.1 s; with the limit restored the queued scrape is answered within 1 s;
  then pressure again with a client queued, and SIGTERM must exit 0 within
  1 s.
* `mixed-*`, `wait-*` (from `fdbc689`): a held slot tied up by a silent
  peer while unfunded checks are refused or waiting; the other slot keeps
  rotating among three fast peers (at least 7 checks each in 1.1 s, no gap
  over 240 ms) from one held port.

The RED came first: `9806fff` (`fdbc689` merged + these rows, product
unchanged), then `80f1eb6` (local branch
`cyljacky02/issue-171-local-resources-red-driver`: `fdbc689`'s `src/` with the
final driver of `05ae888`; tree `8f57e925`). The final driver differs from
`9806fff`'s in two test faults the RED itself showed: on a dead zl4 a client
could take the freed port and connect to itself (echo without a relay), and
the driver's own scrapes needed a port from the range it had exhausted.

### Results

Guests and boots as above (`identity.txt` in every run directory).

| Build | Guest | mixed/wait | precede-listener | precede-stats | precede-both | stats-emfile |
|---|---|---|---|---|---|---|
| `9806fff` RED | both | 4/4 pass | fail: slot on 40010, `bind: ADDRINUSE`, exit 1 | fail: slot on 40011, stats disabled | fail: slots 40011+40013, stats disabled | fail: 1.02 s CPU in 1.01 s |
| `80f1eb6` RED, final driver | both | 4/4 pass | fail, same | fail, same | fail, same | fail: 1.00 s CPU in 1.00 s |
| **`05ae888`** | both | **4/4 pass** | **pass**: 0 of 2 held, then 2 of 2 on freed ports | **pass** | **pass**: 40012+40013 | **pass**: 0.00 s CPU; answered 33 / 497 ms after release; stop 66 / 16 ms |

`precede-both` on the baseline is deterministic on both kernels here:
`bind(0)` handed out the odd ports 40011 and 40013 first, and 40011 is the
stats port.

The same `05ae888`, other suites, same boots:

| Suite | z149-next | z156-floor | Where |
|---|---|---|---|
| unit, isolated netns, non-root | 35/35 steps, 1627/1719 (92 skipped) | 35/35, 1621/1719 (98 skipped) | `ownership/*/171-own-final5-*/unit.log`; same counts as `82aa1d7` |
| #171 `control_capacity` | 14/14 | 14/14 | `*/171-lr-final-*/control-summary.txt` |
| #170 turns | 11/11 | 11/11 | `turns-summary.txt` |
| #169 evidence | 4/4 | 4/4 | `evidence-summary.txt` |
| #182 lane / regress | exit 0 / exit 0 | exit 0 / exit 0 | `budget-lane.txt`, `budget-regress.txt` |
| #175 endpoint_claim, #176 staged_start, #174 plan_wire, #181 cell_wire, #190 listener_withdrawal | 16, 6, 28, 28, 21 pass | the same | `ownership/*/171-own-startup-*` (`startup-suites.sh`) |

After merging local integration `00d61a1` (#184 tests and records; no
`src/` change) as `204220f`, the branch was retested on both guests
(`ownership/*/171-own-post-*`): isolated unit (same counts), mixed/wait
4/4, the four new rows 4/4 (`stats-emfile` 0.00 s CPU, answered 42 / 86 ms
after release), `control_capacity` 14/14 and #170 turns 11/11. The adapter
diff applies to `204220f` and gives `bbd5bcd`'s `src/` and its
`test/wire` plus #184's new files.

The startup suites ran on the `05ae888` and `80f1eb6` binaries alike (the
final tree's drivers, one lock hold): both pass every row, so moving the
stats bind and the slot acquisition after staging changed no outcome those
slices test.

`stats-emfile` logs `stats endpoint: accept refused (MFILE) ...` once and
`accepting again after 7 refused accepts` once per episode
(`ownership/z156-floor/171-own-dev2-*/stats-emfile.log`, and every `final5`).
Under ordinary load nothing changes: the accept succeeds and no pause is
taken.

### Negative controls

* `9806fff` and `80f1eb6` fail every new row on both kernels and pass
  mixed/wait; `05ae888` passes them all. The difference between `80f1eb6`
  and `05ae888` is `src/` alone.
* The 4 unfunded `control_capacity` rows still pass on `05ae888` only by
  starving (their rule: no peer receives a check under the pressure).

### Lab adapter on 05ae888 (for #173)

`45ed233`'s change carried onto `05ae888` by `git merge-tree`, one conflict
(the pool keeps `.kind` and no longer acquires in `Control.init`): local
branch `cyljacky02/issue-171-local-resources-udp-adapter` at **`bbd5bcd`**,
tree `399fa222`. Its `+`/`-` lines equal `45ed233`'s over `82aa1d7`; only
context differs.

* [`adapter/udp-adapter-bbd5bcd-on-05ae888.diff`](adapter/udp-adapter-bbd5bcd-on-05ae888.diff),
  sha256 `93370948d59944dca20cfaf63e0a2502b833c5c726e8bf9ad38b75094395bed8`,
  `src/` and `test/wire/` only.
* Recipe: `git worktree add --detach ../zl4-171-adapter <any commit whose
  src/ and test/wire equal 05ae888's>`, `git apply --index <diff>`; on
  `05ae888` itself `git write-tree` gives `399fa2223ad336ee8b95c3124154d75b86f1b694`.
* Results (`ownership/*/171-own-lr-adapter-*`, `run.sh ... unit adapter`):
  unit exit 0 on both; z156-floor 11/11 adapter rows; z149-next 10/11, the
  unfunded late diagnostic missing its precondition (`late_sent_by_B` 1),
  exactly as `45ed233` did on that guest (`sessions/adfinal-z149.log`).
  Funded late rows: 0 false passes for B, 0 misdelivered, 13-15 late answers
  counted.

The UDP timing is the adapter's on two loopback VMs: it says nothing about
late answers on a real network, and #162 stays held.

### Decisions

* Order, not exclusion: the plan's binds precede the slots, so the kernel
  itself keeps a slot off their ports; no list of reserved ports is kept.
  Ports bound later by anything else are the existing shortfall case.
* The stats bind moved to main so the order is fixed; a failed bind still
  only disables the endpoint.
* Stats accept pause: 10 ms doubling to 500 ms, stop seen within 50 ms.
  Only the stats endpoint; the worker accept path (#117) is untouched.

### Gaps

* IPv6 slots (`[::]`, dual stack) against IPv4 listener ports, port-0
  listeners and inherited listeners are argued from the same kernel rule,
  not run.
* The stats endpoint is still unfunded: under `EMFILE` a scrape waits
  (bounded by one pause after a descriptor frees), it is not served.
* One run per row on two arm64 VMs; no x86_64.

## Earlier runs, not counted

`red1`-`red4`: driver faults found by the baseline itself: a scrape while the
table was full hung (the stats accept needs a descriptor, and
`metrics.Server.serve` then spins on `EMFILE`), the established flow was not
refreshed and idled out, `select()` cannot take the actual range's 28,000
descriptors, a window counted checks by when the peer saw them end, and the
kernel's port answer was asked towards a witnessed peer. `green1`-`green2`:
`/proc/net/tcp` does not list bound unconnected sockets (`ss -B` does), and
`prlimit` cannot raise a hard limit again. `green3` (`90e3094`) passed and is
superseded. `mut-fresh` first did not compile
(`sessions/mut-fresh-build-failed-z156-floor.log`). `ad1` is the
no-quarantine counterexample above; `ad2`/`ad3` ran the adapter before its
rebase onto the merged product.

## Decisions taken in this slice

* `min_checks` is a cell directive requiring `protect control`; no default.
* A funded check ends with a reset (`connect(AF_UNSPEC)`), as HAProxy's
  checks do, so its held port has no `TIME_WAIT`; visible to backends.
* What cannot be acquired does not refuse the start: it is reported and
  retried; checks without a slot are unknowns.
* Each checked listener of a funded cell keeps one of its slots (#170's
  rule); the slots count toward the same global cap of 256 checks in flight.

## Not shown, and gaps

* Two arm64 VMs, one run per row. No x86_64, no release qualification.
* The `/metrics` endpoint is unfunded Control I/O: under descriptor
  saturation it cannot accept. Its thread busy-looped on `EMFILE` until
  `05ae888`, which pauses instead (follow-up above).
* A lost reset can cost the next check on that tuple a SYN retransmission;
  not exercised (loopback loses nothing).
* Funded cells with more targets than slots (the #170 `many` geometry) and
  IPv6 slots are not exercised on the wire; the `many`, `scarce` and `stop`
  rows ran unfunded.
* #167's one/two/three free ports and probe-versus-between-probes matrix,
  recovery capacity (#173) and the descriptor shortfall at start (only the
  port shortfall is forced) are not covered.
* The native UDP evidence is the lab adapter's, not product's; #162's policy
  questions are untouched.
