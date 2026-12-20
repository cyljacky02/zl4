# #172 on #183 + #186: combined Process / Wire receipt

**Scope.** Local integration `ec2db20`, then `86740c4` (#183), `0a1b15c` (#186),
`a308b67` (#172). Tested `cc64c0598715f9e0a754e9be72a94429d63684bf`;
`src/` tree `18b52867f768597061fb7555bb7f2ebf3e7fa8f6`. No #162 or #164 PR merge.
The unpatched product stays pinned. Only the lab patch invokes replacement
when the held policy calls for it. This supplements, not replaces, the
[original eviction counterexample and negative controls](../README.md).

## RED → GREEN

1. **FIFO, Worker Dispatch.** `z149-next-red-1a27419-fifo/run.log`: after
   ENOBUFS, one returned buffer and a still-parked listener, replacement
   returned slot 1 instead of `error.Deferred`. `c74907a` consults
   `canArmNewReceive()` before reserving, retaining `buf_exhausted` and
   `udp_moves_refused{reason="buffers"}`. The existing Relay schedule now
   requires the old armed binding, descriptor and counters to survive both
   zero-credit and queued-with-credit refusals. After the listener gets its
   turn the new receive must be armed. `z149-next-green-c74907a-udp` passed.
2. **Reached address, Process / Wire.** The merge baseline deliberately used
   the unnamed source for a move, as for a bound listener. Both orders in
   `z149-next-red-3efe211-wire` received the first moved reply from `.1`
   instead of `.4`. In full-first B saw ports 40117 then 40113 for successive
   datagrams from the same client to `.4`. `d9bc384` passes the original
   `s.from` to admission, which copies it before insertion. Lookup, insertion
   and removal all use the reached address. The adapter still calls the same
   transaction, not a second implementation.

## Final rows (`*cc64c05*`)

Each directory contains `run.log` (command, build inputs including Zig and
source digests, boot, exit) and, for Process / Wire, `out.jsonl.gz` (one raw
row per case including configuration, binary/driver digests, probes,
health, peer events, socket/RECV observations, deltas and logs). No absent
series in any final movement row. All ten positive/control proxies exited 0.

| aarch64 guest | boot ID | native full-first / nonfull-first RECVs | real connect failure | product pinned |
|---|---|---|---|---|
| z156-floor, 6.12.115+deb13.1-cloud-arm64 | `7d8c4f7b-e26b-4c53-a16b-7c985cfe129b` | [15,16] / [14,16] pass | pass | 2/2 |
| z149-next, 6.18.68-061868-generic | `ee87f85e-cbb3-4693-b763-9cfcd5366afc` | [11,16] / [13,16] pass | pass | 2/2 |

* `held-cc64c05-wire`: the same release binary on both kernels, SHA256
  `32c6658bb7cdedbe3e6f356bb7b879f9b7c9ae41a585b29fa2f0c5115d476ec7`.
  A and B initially answered `f00d`; only A stopped answering the native UDP
  probe. Both remained open and observable for all data. #169 reported UDP
  fail/pass on the two actual server ports. The pressure phases ran **between**
  probes. A resumed answering, and the driver observed UP. The driver checks
  all six probes, including which got an answer. This is not a probe-overlap test.
* In each native row one listener bound `0.0.0.0:62600`. On **each** ring a
  single client socket had separate bindings for `.4` → A and `.2` → B,
  verified by incremental kernel RECV counts. With 1–5 global slots free,
  `.4` was refused on the full worker and moved on the other. Each `.2`
  sibling kept its own B tuple and reply source. For example, next/full-first
  client 2998 kept port 40006 at B for `.2`, while `.4` moved to B: the
  trigger and next token both arrived from 40056. Each client reply had
  exactly the requested source address, port and bytes.
* Per row: **8 attempts = 4 committed + 4 deferred + 0 failed**. Two local
  slot refusals, one real descriptor limit and one exhausted 40000–40127 UDP
  source range. The old sockets and ring counts survived; no refused token
  reached any peer. B saw each trigger and follow-up once; A saw no relayed
  data while DOWN. One released port was taken by the source retry. A late
  reply on the retired port did not reach a client. The first refused flow
  reached A on its original port after recovery.
* `connect-failure` in each held run: explicit TCP `check=` makes B eligible
  despite **no UDP route** to its address. An `IP_FREEBIND` UDP observer on
  `192.0.2.1` adds no route. An independent UDP `connect_ex` returned 101;
  the proxy logged `connect: NETUNREACH`. Both peers saw zero refused data.
  **1 attempt = 0 committed + 0 deferred + 1 failed**, `connect_failed` and
  move rejection reason `connect` each +1, no new session. After A came back
  it saw the original tuple. No packet left the isolated namespace.
* `product-cc64c05-pin`: unpatched release binary SHA256
  `b5f70ea0a05c9123b7cb42d4ad77ecd768d6026864acc12910ee85343802cfa8`.
  With explicit TCP checks reporting fail/pass, both workers kept forwarding
  established data to A, unchanged tuples, zero attempts or commits. This is
  a policy control, not evidence that a pinned client recovers from an outage.
* Supporting Dispatch runs: `z156-floor-product-cc64c05-udp` 17/17 and
  `z149-next-held-cc64c05-udp` 21/21, filtered mini-build including imported
  tests. Not the full multi-layout suite. The Zig summary and exit, not a
  `failed command` line accompanying stderr diagnostics, determine these counts.

## Controls and unsuccessful attempts

* `2990524` setup invalid, not product RED. Varying VIP alone on one client
  gave 16 RECVs on one ring and none on the other. The driver now selects a
  client pair per observed ring, never assumes a particular hash, and fails
  the precondition if it cannot establish both pairs.
* `3efe211` product pinned control passed both orders. In the `d9bc384`
  movement rows all peer and accounting checks passed but the OS check
  flagged three sockets already there at startup. The old observer knew only
  TCP/UDP; #175 owns three abstract Unix claims. `25aa74a` matches their
  actual fd inodes to `/proc/net/unix` and requires all three names in the
  wildcard setup. The two orders passed on both kernels. `cc64c05` adds the
  separate real failure and retests both orders.
* `z149-next-leak-cc64c05-wire`: `../lab/mutate.py` `leak-socket` on the
  adapter. Both orders still detect the unbound leaked socket and the
  connect-failure case detects changed sockets. No blanket subtraction of
  the initial fd count. `z156-floor-lostvip-cc64c05-wire`: adapter with
  `&s.from` replaced by `&.{}` at replacement (same source as `3efe211`).
  Both orders fail on wrong-source and changed-port receipts; connect-failure
  passes, as it never publishes a replacement.

## Reproduce without candidate history

Use a clean checkout containing this record. The single lab-only
[`combined.diff`](../adapter/combined.diff) applies to `cc64c05` with Git,
SHA256 `916f1fc9ff022d4df8be274eb370af54a950e656051df59435d10119764d063e`.
The final patch updates the UDP blob IDs for the fixed tree, not the hunks.
It ports the held [#169-on-#162](../../2026-12-20-issue169/native-udp-162/README.md)
checker (`health.zig` identical), wires its group settings in `Plan.share`,
keeps the integrated TCP local-failure filter, and adapts #162's selector,
passive checks, metrics and movement caller to #172/#186. Do **not** stack
any older patch on top. No unpublished candidate commit is needed.

```bash
# Repository root; paths used by the runner assume macOS + the two Lima guests.
set -euo pipefail
base=$PWD/docs/research/data/2026-12-20-issue172
patch=$base/adapter/combined.diff
scratch=$(mktemp -d)
export GIT_INDEX_FILE=$scratch/index
git read-tree cc64c05
git apply --cached "$patch"
git write-tree --prefix=src/  # c171dc7091393d85e9ad030515141305bf3c31cf
git checkout-index --prefix="$scratch/" -- src/*.zig build.zig build.zig.zon
git archive cc64c05 bench | tar xf - -C "$scratch"
unset GIT_INDEX_FILE
# The checkout's test/wire/udp_move_transactional.{py,sh} must match cc64c05.
# Use new labels: archived output and guest directories are never overwritten.
label=$(date +%s)-$$
for vm in z156-floor z149-next; do
  bash "$base/combined/run.sh" "$vm" wire "held-$label" "$scratch"
  bash "$base/combined/run.sh" "$vm" pin "product-$label"
done
bash "$base/combined/run.sh" z149-next udp "held-$label" "$scratch"
bash "$base/combined/run.sh" z156-floor udp "product-$label"
```

The runner uses persistent per-label guest directories and one exclusive
`flock -x -w 1200 /tmp/zl4-167-timing.lock` per invocation. Zig 0.17.0,
`build --release -Dtarget=aarch64-linux -Dcommit=<label> -j1` for wire;
changing the label changes the binary digest. Each case gets fresh
`unshare -n`, loopback only, a watchdog, non-root uid 501 with groups cleared
and no new privileges. Numeric namespace IDs can be reused after exit.

**Limits:** two arm64 guests only. No #162 approval, new movement policy,
#170 scheduling guarantee, simultaneous moves, correlated overload,
second outage, external network, or release qualification. Submission and
FIFO refusal remain Dispatch observations; `memory`/other `socket` refusal
and a mid-acquisition health race were not forced on the wire.
