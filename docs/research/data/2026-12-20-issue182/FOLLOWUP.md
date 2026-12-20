# #182 follow-up: pay for the datagram before publishing a binding

`bbe1eeb` merged #182 `4ee2c9f` onto integration `3d823c3`. Integration was
rechecked before the final runs and still at that revision. `fdca29e` is the
product tested on both guests; `49a29a6` changes only the retirement probe.
All `followup-*` paths below are under the guest name in this directory.
The earlier `README.md` and pre-follow-up evidence are retained.

## Contract and observations

A whole datagram needs payload-byte, operation and retained-buffer headroom
before taking any new binding resource. No dispatch intervenes between this
worker's check and queueing. Submission alone creates a send charge. Final
completion releases the original length, regardless of success. A first send
in an enforced cell also preflights submission room. `max_flows` still counts
bindings process-wide through final retirement; requested per-flow send caps
span replacements. The optional per-worker accounting table has one 16-byte
record and one 4-byte index per session slot when any flow send cap is
requested. It never stores a payload. Only requesting cells attach accounts.

`overload shed` is explicit consent to prequeue whole-message loss, including
established traffic in both directions. No cell can impose this on a sibling
through `min_buffers`. A consenting named best-effort sibling may share a
reserve; an implicit listener cannot. A binding-only `max_flows` needs no send
policy. Unenforced configurations keep their normal behavior. No change to
pinned recovery, ADRs, socket queues or the buffer allocator.

### RED then GREEN, z149-next

Each row has its original config, boot, driver and binary identities. The
numbered directory pairs are `followup-redN` and `followup-greenN`.

1. `e7a48e0` vs `8698335`, `rows.jsonl`: saturate a 40-buffer parent using
   two listeners (32 + 8). A third listener's first datagram was shed, yet
   opened/active rose 5 → 6, binding credits 4 → 5 and `/proc/net/udp` showed a
   newly connected socket. After the fix all remained unchanged; the retry
   got a full peer echo and exactly one socket.
2. `a5a51d2` vs `260d6c1`, `rows.jsonl`: the **test-only caller adapter**
   requested a move before the triggering send. RED changed the kernel tuple,
   counted a move and lost the trigger; the original backend was no longer
   bound. GREEN deferred once, left both peers silent and retained the old
   socket. After relief a non-trigger reached the original peer on that tuple;
   the next trigger reached the other peer exactly once and the next request
   used the new tuple. This is not an enabled movement policy or a #162 run.
3. `b9ee96c` vs `0160491`, `policy/rows.jsonl`: the old binary failed the
   four new #181 controls: implicit send consent, explicit `refuse_new` with a
   listener cap and two nonconsenting reserve competitors. GREEN passed all
   28 (the previous 24 included) at check and launch.
4. `2b915db` vs `ae4f88d`, `rows.jsonl`: RED rejected byte limits at `-t`.
   GREEN held two 1200-byte replies in a 4096-byte buffer geometry, then
   tested the other direction. Against 2500/2600/2700-byte flow/listener/cell
   limits, empty requests and exact 100/200/300-byte requests arrived whole
   from the right tuples. 101/201/301-byte requests did not arrive and
   incremented only the corresponding scope. An empty reply filled the third
   operation, the next was shed. Peak payload was 2700; quiescence returned
   bytes, pending and held to zero. Negative control `followup-mut1` built
   `49a29a6` with the three `+ send.bytes > m)` tests in `src/budget.zig`
   changed to `+ send.bytes > m + 1)`. All three forbidden requests arrived;
   the driver failed each independently and measured a 2701-byte peak.
5. `3178011` vs `6ae36da`, `unit.log.gz`: Worker Dispatch, disabled full
   ring. RED opened a session on first submission refusal (expected 0, found
   1). That first archive also omitted bench analyzer sources, so its overall
   build is invalid. With the sources included the dispatch test passed, as
   did the replacement test with a prior unsettled send and cancellation.
   Use the clean final unit runs below, not this development cache, for totals.

## Integrated runs

| Guest | Kernel / boot | Release SHA-256 (`fdca29e`) |
| --- | --- | --- |
| z149-next | 6.18.68-061868-generic / ee87f85e-cbb3-4693-b763-9cfcd5366afc | `d5f327e27ecd03926bf3579530c6082abbb26bff8da470771c12dfa71aea9abe` |
| z156-floor | 6.12.115+deb13.1-cloud-arm64 / 7d8c4f7b-e26b-4c53-a16b-7c985cfe129b | `cd74aceadd6e468004f7ed6081c4f833be47faa70512568c954b784f58bd6a2a` |

- `followup-final1/rows.jsonl`: per guest 11 of 12 static requirements passed
  as written, all four best-effort controls passed and all six counterexamples
  reproduced (quiet 0/12; TCP stalled where present). One and two busy
  listeners each left 12/12 quiet requests served; the established TCP echo
  completed in 0.199–0.716 ms across those rows. Four continued-pressure rows
  per guest at `--stream 1000` served 24/24 quiet requests; the three with
  TCP returned the exact additional 1000 bytes on the warmed connection in
  0.182–0.638 ms. These are observations, not service thresholds.
- **Retained failed attempt:** `retire-on` held all 8 allowed buffers and the
  single binding. The new client did not reach its peer, but the driver
  demanded a `cell_flows` refusal even though send admission now comes first.
  `49a29a6` lets those 20 offered replies hold up to 21 buffers to isolate
  the binding limit. `followup-recheck1/rows.jsonl`: on the **same binaries**,
  three trials per guest each rejected the new flow exactly once at the flow
  limit, with zero send sheds, then accepted and echoed after retirement.
  The best-effort control admitted while retiring. First-admission and
  mixed-byte checks also passed again on both guests.
- `followup-recheck1` additionally includes the two `49a29a6-move` builds and
  their wire rows. Both passed. The first floor run lacked the `patch` tool
  after its product suites; no packages were installed. Both rechecks applied
  the same one-hunk replacement to fresh guest copies (identical patched
  `src/udp.zig` SHA-256 `0a8ca5fd2ab1d815a89451317b69e1c2bc7e42f288f1396efb6f9c6488d570ad`).
- `followup-final1/regress.out`, `unit.log.gz` and separate suite JSONL files:
  Zig fmt clean. Debug `zig build test -j1 --summary all` 35/35 steps; next
  1615/1707 (92 skipped), floor 1609/1707 (98 skipped). #181 28/28. #174,
  #176, #188 refusals and eight accounting cases, #168 small, #172 pinned
  and three #183 credit controls exited 0 on each guest.

## Replay and scope

Fresh `git archive --format tar.gz REV src build.zig build.zig.zon test bench zl4.conf.example`.
Persistent guest scratch under `~/z167-lab/182f-06ea28-7VkqB8` (next) and
`~/z167-lab/182f-06ea28-ZRy4Kf` (floor), one directory per attempt, retained.
Each guest session ran under one `flock -x -w 1200 /tmp/zl4-167-timing.lock`
with a 2200 s watchdog. Inside it use `ZL4_TIMING_LOCK=none` and:

```sh
bash test/wire/cell_budget_lane.sh "$zig" "$archive" "$rev" "$run" "$kernel" "$boot" all
bash test/wire/cell_budget_regress.sh "$zig" "$run" "$kernel" "$boot"
bash test/wire/cell_budget.sh "$out" "$bin" isolate --busy 2 --first
bash test/wire/cell_budget.sh "$out" "$bin" bytes
# Separate unpacked tree ONLY; never ship this adapter.
patch -p1 < test/wire/cell_budget_move.patch
"$zig" build -j1 --release -Dcommit="$rev-move"
bash test/wire/cell_budget.sh "$out" zig-out/bin/zl4 isolate --busy 2 --move-adapter
```

Zig 0.17.0, native arm64 Linux. Every pressure row has fresh isolated network
namespaces, watchdog, a nonroot proxy and independent clients/backends. The
lane prints all attempts including expected counterexamples: inspect roles,
violations, invalids and exits, not just the outer script status. This is not
release qualification, a fairness guarantee, a TCP budget or kernel-memory
accounting. No NIC, Issue 77, CI, remote writes or spend.
