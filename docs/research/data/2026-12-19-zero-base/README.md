# Independent check of three architectural assumptions

[Decision proposal](../../2026-12-19-zero-base-architecture.md) · [previous archive](../2026-12-19-udp-contracts/README.md). These are diagnostic inputs, not safe patches to ship. From here: `shasum -a 256 -c SHA256SUMS` and `python3 -B derive.py`. Passing verifies the archived **failures** too; it is not a release gate. Never use `python -O`.

## Rebuild and run

The guest was Linux `6.18.68-061868-generic` (arm64), Zig 0.17.0, Python 3.14.4, iproute2 and util-linux. Use a fresh disposable Linux VM with io_uring allowed. The `mixed` network setup runs as root inside a private namespace and spawns the proxy without root or supplementary groups. The other probes drop privileges before Python. Inspect the scripts first. Use only trusted binaries. No shared interfaces, physical network or external server. Each invocation gets its own namespace, **not** one per line of a multi-case driver.

From the repository root, with objects `77d1c36`, `293dd2f`, `91636a3` fetched, assemble the inputs (Bash):

```bash
set -euo pipefail
src=docs/research/data/2026-12-19-zero-base
out=$(mktemp -d)
for x in 77d1c36 293dd2f 91636a3; do
  mkdir "$out/$x"
  git archive "$x" src build.zig build.zig.zon 'bench/*.zig' | tar xf - -C "$out/$x"
done
for x in activation reserve-one; do
  cp -R "$out/77d1c36" "$out/$x"
  patch -d "$out/$x" -p1 < "$src/$x.patch"
done
cp "$src"/{owners,incumbent,rejection,mixed}.py "$out/"
echo "$out"
```

In that directory as a normal guest user (do not overwrite archived outputs):

```bash
set -euo pipefail
uname -r; zig version
for x in 77d1c36 293dd2f 91636a3 activation reserve-one; do
  (cd "$x"; zig build --release -Dcommit="$x")
  sha256sum "$x/zig-out/bin/zl4"
done
lo() { sudo -n timeout 30s unshare -n bash -ec '
  ip link set lo up
  exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs python3 -IuB "$@"
' _ "$@"; }
ns() { sudo -n timeout 20s unshare -n python3 -IuB mixed.py "$@"; }
lo owners.py plain
main=./77d1c36/zig-out/bin/zl4
for x in 77d1c36 293dd2f 91636a3; do
  bin=./$x/zig-out/bin/zl4
  lo owners.py "$bin"
  lo rejection.py "$bin"
  for m in shared spare split expiry wide default default-spare; do ns "$bin" "$m"; done
done
lo rejection.py ./activation/zig-out/bin/zl4
for x in activation 77d1c36; do lo incumbent.py "$main" "./$x/zig-out/bin/zl4"; done
for variant in --lease --placebo; do lo incumbent.py "$main" "$main" "$variant"; done
for m in shared expiry wide; do
  for x in 77d1c36 reserve-one reserve-one 77d1c36; do ns "./$x/zig-out/bin/zl4" "$m" --matched; done
done
```

## What the data mean

- `builds.log` identifies unmodified main and PRs 164 and 162, respectively. `activation.log` and `diagnostic.log` name the two **separate** main variants and the changed source digests. The native binary hashes may differ on a different toolchain, guest or CPU. Diagnostics have not passed the product suite.
- `owners.jsonl`: 128 persistent, unconnected IPv4 client sockets; an exchange verifies each reply's source, port, tag and backend. The same client set repeats before and during a membership change, then after 100 ms settling after the second process exits. `changed` lists indices now reaching the other backend. `dual` means that, **without another request**, two independently tagged unsolicited replies sent to the two known upstream socket addresses both reached that client from the VIP. Not duplicated requests, and no claim that the product supports hot reload. `plain` replaces both proxies with Python sockets and has no upstream peers. `duplicate` uses a single config with two identical listener addresses and different backends. `-t` and launch must both succeed for these archived configurations.
- `rejection.jsonl` / `activation.jsonl`: send unique tags from launch to observed exit (up to 120 ms), then read the backend. `late` means `affinity off` plus `reuseport_steer cpu`, UDP only. The first failed runtime precondition is affinity. `syntax` is an unknown directive, `valid` omits steering. Attempts and packet counts depend on scheduling. No claim that traffic followed the printed rejection or that `-t` promises a bind check. `activation.patch` delays only entry to `Worker.run` until `Workers.launch` succeeds; it still binds and logs, and does not wait for auxiliaries.
- `incumbent.jsonl`: one-worker main already owns 64 warmed client paths. A four-worker candidate fails as above, either on that port or a different one. Each attempt sends for ~30 ms and drains both receivers with 40 ms quiet windows. `missing` is the list of IDs absent at both, **not** a kernel drop trace. Confirm every original upstream tuple again after withdrawal. Separate experiments `lease.jsonl` compare a cooperating abstract Unix datagram socket acquired **before exec** against the same launcher with disjoint lock keys. Traffic spans the exit, ~50 ms per attempt. `rc=3` belongs to the refusing wrapper, `rc=1` to zl4. The final script adds the two launcher options, enlarges the observer receive buffer, and emits `variant` and `rc` absent in the original non-wrapper archive. Compare within a family, not rates across them.
- `mixed.jsonl`, `defaults.jsonl`, `matched.jsonl`: the new TCP client sends exactly one byte after the backend accepts. `on-time` means the backend read it before removing UDP pressure, **not** a latency SLO. `after-relief` means it did not become readable over ~710 ms (~950 ms in defaults), then received that same byte and completed an echo after qdisc removal. `closed-no-byte` means EOF/reset without data. Both TCP endpoints use loopback. The only shaped hop is the UDP client veth at 1 kbit/s; removing the qdisc can discard UDP data. No UDP delivery claim. A warm-up reply precedes `sent`. Small cases use four UDP clients, `sndbuf 1`, UDP idle 500 ms, tick 20 ms, 64 × 4 KiB (128 in `wide`), TCP idle 5 s except `expiry` at 400 ms. `split` gives **each** protocol its own 64-buffer process and worker, not equal total resources. `before_relief` is the UDP process and `tcp_active` the TCP process. `default` and `default-spare` use 144 UDP clients, UDP idle 1.5 s, one worker, default arena, socket buffers, SQ, and tick; not a default workload. The driver gained `--matched` and default cases after the first trials. In `--matched`, replay identical batch sizes rather than adapting to occupancy. `reserve-one.patch` only prevents a **UDP reply** from taking the last buffer per the worker's userspace count. Other paths or already selected buffers could consume that credit; one is not a general reservation policy.

These are finite observations. `derive.py` verifies exact counts for the archived inputs. A fresh run may have different hashes, counts, timing and remapped indices; retain every row including failed preconditions, and compare peer-visible outcomes, not bitwise similarity.
