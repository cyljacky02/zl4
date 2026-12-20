# #181 follow-up: startup descriptors and unique, complete scrapes

On z149-next, aarch64 Linux `6.18.68-061868-generic`, boot
`ee87f85e-cbb3-4693-b763-9cfcd5366afc`, Zig 0.17.0. Scratch retained at
`/home/bread.guest/z167-lab/181-truth.5NzTUOAG`. `base/log`, `integrated/log`
and `full-4bde01c/log` give build, kernel, memory and binary identities.
The JSON rows include the binary digest, driver identity and observations.

## Observations

- `blind`, `aux`, `scope`: first failures on `b6bb686` (`65fe81bc…`).
  Denying `getdents64` via strace in the child left **11** open descriptors
  visible to the observer, but the receipt said `unknown` used and **128**
  free under NOFILE 128. With two health targets, both peers saw a completed
  probe, 11 remained open and the receipt said **115** free. The corrected
  figures are `unknown`/`unknown` with a limit-only ceiling, and **117** free
  with a snapshot ceiling of **58** TCP relays. Probe targets and the
  requested stats listener belong to estimates, not that snapshot.
- `integrated`, `ephemeral`: after integration `234b38d` (including #169
  health labels and #175 raise-before-claim), `7acdb09` (`bfff8332…`) still
  collapsed two bindings on different link-local scopes and two port-zero
  declarations. Compare the `bind` traces with the lists, including duplicate
  samples, from `-t`, startup, `/metrics` and shutdown. `cells_scopes` uses
  loopback and one dummy link in the private namespace, both with the same
  IPv6 address. The resulting labels retain `%1` / `%2`; `:0#1` and `:0#2`
  denote file-order directives, not kernel-assigned ports. Health and cell
  reports agree.
- `capacity-red`: on that integrated binary, without health, a successful
  HTTP scrape contained only **631/1024** worker lines (65,521 bytes). With
  one health target all appeared: the extra mapping happened to round up
  to a huge page. The fix budgets aggregate, cell, worker and checked-server
  series separately rather than relying on that rounding. `full-4bde01c`
  produced **81,265** and **82,606** bytes respectively; both included all
  256 listener samples (64-byte cell name) and every worker id, 0–1023.
  NOFILE 640 intentionally restricts startup to one running worker (one
  LISTEN socket on the checked port; the second worker reports MFILE).
  This exercises maximum configured cardinality without 262,144 sockets.
  It does **not** demonstrate 1,024 live workers. A future all-or-nothing
  startup contract will need another way to exercise that precondition.
- `replay-b6bb686`: all six new cases fail with the final driver against
  the original binary. That baseline predates #169, so `integrated` and
  `capacity-red` isolate the failures from the absence of health metrics.
- `full-4bde01c`: candidate `4bde01c4ff71a1d408e2b70ed68f190fcc3176c0`
  (`b3b63474b38c2bc8fe1f235077ce34a21950fd460610761c9f7688238ece4668`).
  #181 **24/24**, #174 **28/28**, #175 **16/16** pass. Zig fmt clean;
  **35/35** build steps, **1,333/1,425** tests passed, **92 skipped**.
  The earlier `final-4bde01c` attempt in scratch passed #181 but omitted
  `bench/` from the tarball: six unit compilation steps failed on missing
  files. The complete archive above produced the identical binary digest.

## Replay

`git archive --format=tar.gz 4bde01c -- build.zig build.zig.zon bench src test zl4.conf.example`
provides the complete inputs. Transfer to new guest scratch, unpack, use a
private `ZIG_GLOBAL_CACHE_DIR` and the guest Zig under `~/w/zig-aarch64-linux-0.17.0`.
Check the kernel and boot above and available memory (over 1,300,000 KiB).
Run the following under one `flock -x -w 1200 /tmp/zl4-167-timing.lock`;
`none` disables nested locks. Each wire row has a fresh network namespace,
watchdog and non-root proxy. Use the same driver with the earlier binaries
and individual case names after the label to replay the counterexamples.

```bash
zig fmt --check src build.zig
timeout -k 10 900 zig build -j1 --release -Dcommit=4bde01c
export ZL4_TIMING_LOCK=none
bash test/wire/cell_wire.sh zig-out/bin/zl4 wire full-4bde01c
sudo -n timeout -k 10 1200 unshare -n --fork bash -ec '
  [[ $(readlink /proc/self/ns/net) != $(readlink /proc/1/ns/net) ]]
  ip link set lo up
  exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
    env HOME=/home/bread.guest ZIG_GLOBAL_CACHE_DIR="$1" "$2" build test -j1 --release --summary all
' _ "$ZIG_GLOBAL_CACHE_DIR" "$(command -v zig)"
bash test/wire/plan_wire.sh zig-out/bin/zl4 plan full-4bde01c
bash test/wire/endpoint_claim.sh zig-out/bin/zl4 claim full-4bde01c
```

One kernel lane, not release qualification. No admission or enforcement change.
