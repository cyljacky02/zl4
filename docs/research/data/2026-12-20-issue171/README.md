# #171: a cell's Control minimum, held under UDP data saturation (Process / Wire record)

Branch `cyljacky02/issue-171-control-capacity`, cut from local integration
`3d823c3` (#168, #170 included), merged with integration `3b53574` (#182) in
`c1f7c02`. Final tested product commit: **`82aa1d7`**. Nothing was pushed,
merged to integration, run in CI or rented; no NIC or Issue 77 work; no
guest-global change. `python3 -B check.py` recounts every row below and exits
0 only if each is as stated.

## What changed

* `cell <name> { protect control  min_checks N }` declares the cell's Control
  minimum: N health checks at once per address family its checks use. No
  default, no spare: without `min_checks` nothing changes.
* `src/control.zig`: before any worker runs, zl4 **acquires** the slots. Each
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
  saturation it cannot accept, and its thread busy-loops on `EMFILE`
  (observed, not fixed here).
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
