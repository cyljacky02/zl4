# Pre-size the fd table before the first thread exists

`presize_fds` (default on) grows the process's file-descriptor table to
`2 × max_conns + 128` entries in one step at startup — a `dup2` of a
throwaway socket onto the highest descriptor wanted, then closed — before
any worker, health or stats thread is spawned. The knob exists only so the
A/B that measured it can be re-run (`presize_fds off`).

**Found by the burst rig, not by reading.** Issue #52 started from the tail
rig's first-exchange cohort: under a simultaneous burst zl4 completed every
connection's first exchange together, ~80 µs per connection on loopback
and 4–5× haproxy's cohort median. `bench burst` (issue #52's rig,
`bench/burst.sh`) isolated the setup path and found two things at once. In
the burst, zl4 spent 0.8× haproxy's CPU per connection yet finished later
and idle for 45% of its window. In the pipelined regime (one connect per
millisecond) its first exchange was 80 µs at the median but 2–12 ms at p99,
where haproxy's p99 was ≤ 1.4 ms — and only on a freshly started zl4: the
same invocation's second burst had no tail. Pinning, the tick rate and the
linked connect timeout moved nothing; CPU per connection was identical cold
and warm, so the stalls were off-CPU; the buffer arena (pre-faulted,
ADR-0009) and the connection pool (written at init) were already warm.

What grows with live descriptors, never shrinks, and is paid by a
multi-threaded process but not by single-threaded haproxy or the
single-threaded generator is the fd table. The kernel grows it by doubling
(fs/file.c `expand_files` → `expand_fdtable`), and `expand_fdtable` calls
`synchronize_rcu()` on every doubling once `files->count > 1`, i.e. once
the process has more than one thread. zl4 always has (main, workers, health,
stats). A grace period on the 2-vCPU Azure runner the A/B ran on is
12–17 ms (the stall each `slowest:` cluster below shows), and every
connection whose accept or connect lands inside it waits.

The generator's `slowest:` field made it falsifiable before the fix ran:
the five slowest connections of an unpresized zl4, cold, 1 ms apart, were
`507 508 509 510 511`, `251 252 253 254 507` and `123 124 125 126 127` in
three reps — consecutive indices right after the doublings at fd 256, 512,
1024 (two fds per connection, ~10 held by the process), each one ~1 ms less
delayed than the one before it. Presized, the slowest five were scattered
at 1–2 ms, as haproxy's were. Run 33721890884, `docs/research/data/
2026-09-03-burst/findings-run3.log`, c1024, medians over 3 reps:

| | zl4 unpresized cold | zl4 presized cold | haproxy cold |
|---|---|---|---|
| 1 ms stagger: cohort p99 / max | 9.1 / 16.2 ms | 1.15 / 2.0 ms | 1.20 / 2.0 ms |
| burst: cohort p50 | 92 ms | 32 ms | 25 ms |
| burst: CPU per connection | 83 µs | 81 µs | 103 µs |

**The burst number was mostly the grace periods.** Presizing took 60 ms
off a 1024-connection burst's 92 on that runner (six doublings; six grace
periods of 12–17 ms would be 72–102, overlapping the batch's own work)
and ~190 off a 4096-connection burst's 302 in the one clean unpresized
rep (the other two lost a connection — issue #54, an SQE reservation
defect independent in cause and exposed by the stalls, fixed the same day, ADR-0001's 2026-09-03 note; presized 111, haproxy
108; eight grace periods account for 96–136 of the 190, the remainder is
presumably the batch serialised behind them, unmeasured). The
"4–5× haproxy" became 1.3× cold and 1.0× warm at 0.79× the CPU. The
fraction is one runner class's; the tail rig's cross-class drop at c1024
was 76–90 → 14–28 ms. *(2026-09-03, later the same day: the burst rig
re-run presized on run 1's faster class — `findings-run4.log`, in the
rep-major order, another job, compared with `findings.log` by the direct
floor — put zl4's stagger-0 cohort p50 at 28.9 ms against the unpresized
76.4 at c1024 and at 98 against 263 at c4096: 62% and 63% off on that
class against 65% (92 → 32) and 63% (302 → 111) on this one, with
haproxy at 15.8 and 63 there: 1.8× and 1.55× haproxy's, and 0.8× at
c512, on that class, against the 1.3× above on this one.)* What remains
of #52's
shape is real but small: zl4's batch stays tight (max − p50 3–5 ms) where
haproxy's spreads, because the completion ring is FIFO and a burst's
accepts and connects are ahead of its first request recvs.

**Why not a bigger `NR_OPEN_DEFAULT`, `MAP_POPULATE` or a kernel fix.** The
table's growth policy is the kernel's; the only thing userspace controls is
*when* the growth happens, and before the first thread is spawned
`files->count == 1` and there is no grace period to wait for. The cost is
one `dup2`, one table allocation and one log line at startup: the kernel
rounds the table to a power of two, so `2 × 20000 + 128` (the tail rig's
`max_conns`) is 65536 entries, 512 KiB plus bitmaps, and the default
`max_conns 65536` (131200 wanted) is 262144 entries, 2 MiB; RSS rigs should expect that
much more resident from the start rather than grown under load. With `RLIMIT_NOFILE` below the wanted size the presize
stops at the limit and says nothing — `raiseFileLimit` runs first, so that
is the hard limit, and the log line then shows the smaller reach.

**Where this reaches beyond loopback.** At W=8 all eight workers share one
table, so every doubling stalls all of them at once; the NIC rig's
2026-09-02 rr c256 rows, where every generator's p99.9 sat at 193–204 ms
in the same row, are predicted to be this (16 × 256 connections = 8192
fds, eight doublings, on a rental whose grace periods are its own). The
split rental on #45 tests it.

**What would reopen this.** A kernel that drops the `synchronize_rcu` from
`expand_fdtable` (it is there for `fd_install`'s lockless fast path; there
has been no upstream move to remove it as of 6.17) would make the presize a
no-op but not wrong. A deployment that must run with `max_conns` above what
`RLIMIT_NOFILE` allows already fails for other reasons.

**The same-job A/B on the tail rig (#52's P22, run 33723716783,
`docs/research/data/2026-09-03-tail-presized/findings-ab.log`).** The
p99.9 result reproduces same-population: unpresized, zl4's c1024
whole-run p99.9 is 1.44–1.92× its steady one and its cohort p50 61–71 ms;
presized, 1.00× and 16–27 ms, haproxy unchanged. The steady p99.9 itself
also moves, and the arithmetic says why it would: six grace periods of
the burst runner's 12–17 ms inside a 10 s rep would delay 0.7–1.0% of
its samples, which is p99.9 territory, and the unpresized reps' steady
p99.9 (34–49 ms) does sit above the presized ones' (33–35). What did not
come out as predicted is throughput: the unpresized binary was *ahead*
at c512/c1024 in that job — 11.6% and 6.7% on medians, 2–16% across
per-rep pairs — where "within 3%" was predicted. The
rig runs its variants one after the other, so runner drift over the
minutes between them is not separable from an effect, and the presized
binary's own spread across two runs covers most of the gap; the
mechanism gives no per-request cost for a larger table (steady-state rr
allocates no descriptors). It is recorded as a failed prediction with a
named confound, not as a regression. A second same-job A/B
(`findings-ab2.log`, run 33724721590, on the split run's slower runner
class) came out within 2% on medians in req/s and stime at c512 and
c1024, with the cohort result reproduced (unpresized cohort p50 92–102
ms and whole-run p99.9 2.05–2.16× steady; presized 24–34 ms and
1.00–1.02×): the first A/B's gap was the runner. A rep-major
(interleaved) order remains the better rig for any future throughput
A/B on this runner pool. *(Run 2026-09-03, later the same day, as
`bench/tail.sh`'s new default order — reps outermost, variants innermost,
the list rotated one place per rep, so the members of a pair are 14 s
apart rather than 167: `findings-ab3.log`, run 33737416171, #52's P23. The median
paired ratio zl4-nopre ÷ zl4-2048 in req/s is 1.002 / 0.993 / 0.992 /
0.993 at c32 / c128 / c512 / c1024 and 0.993–1.005 in stime, with no
pair at c512/c1024 more than 3.4% from 1.00 and no first-of-pair effect:
presizing costs nothing at steady state on this rig, and the first A/B's
gap was the runner. The cohort result reproduced a third time. One
sentence above does not survive it: "the steady p99.9 itself also moves"
rested on the first A/B, and across the three A/Bs the unpresized minus
presized c1024 steady p99.9 on medians is +1.8, +1.2 and −21.6 ms — the
last because two presized reps of the third carry a ~60 ms steady event
(steady max 71.5 / 78.1 ms) that the second A/B's r3 also had and no
unpresized rep on that class has: three of six against none of six, too
few to call, no mechanism, an open observation on #52. A fourth run with
haproxy as a third variant (`findings-ab4.log`, P24) added no such rep
for either zl4 binary and one for haproxy (steady p99.9 64.0 ms, max
73.2, the same shape), which makes it the runner's event; on that class
the count stands at presized 3 of 9, unpresized 0 of 15 (the split
run's six included), haproxy 1 of 6.
The arithmetic still predicts a lift; the data puts it under this rig's
tail noise.)*

**Revalidated on writing (2026-09-03):** `sys.presizeFdTable` runs from
`main.run` immediately after `raiseFileLimit`/`raiseMemlockLimit` and
before the worker spawn loop; the health and stats threads spawn later
still. CI run 33721893233 (bench.yml, both columns) logs `fd table presized
to 18128 descriptors` for the CI conf and its rr/bulk points are unmoved.

**Revalidated 2026-11-01 (#99).** `expand_fdtable()` still calls `synchronize_rcu()` whenever `files->count > 1` (`fs/file.c`, v7.0 L252-265). The function is byte-identical at v6.17, v7.0, v7.3 and current master (`docs/research/2026-11-01-kernel-floor-candidates.md` §7), so the decision holds on every kernel in ADR-0027's range.
