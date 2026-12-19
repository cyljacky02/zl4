# Cell lab: reproduction and scope

[Design and decisions](../../2026-12-20-first-principles-l4.md) · [papers](../../2026-12-20-systems-papers.md). One arm64 Linux `6.18.68-061868-generic` guest, Zig 0.17.0, Python 3.14.4. Native release processes unless noted. [Identity](build.log) · [guest and final driver hashes](guest.log). No binaries, privileged host changes, rented equipment or production claims. Six experimental patches against main, **not a stack or shipping fixes**. They are constrained to the fixtures; they were not put through the product suite. No Issue 77 work.

## Check the historical record

```bash
# In this directory, not the repo root
shasum -a 256 -c SHA256SUMS
python3 -B derive.py
```

`derive.py` checks internal consistency including known failures, not readiness to ship. Some scripts report unexpected outcomes with exit zero; inspect the rows. The 154 JSON rows include individual reply sizes and controls, not 154 independent experiments. Numbers of requests are not numbers of independent trials. Match kernel, configuration, offered traffic, ordering and binary, not just process name. No inferred production incidence or latency percentiles from individual sparse probes.

## Prepare

Use Bash, Git and `patch` in a checkout containing `77d1c36fa171df031169a385d0b85199323d1426` (main) and `91636a389c9dae92f398624e6c4c4028c24d46e2` (#162). Run at repo root with a **new** directory:

```bash
bash docs/research/data/2026-12-20-cell/prepare.sh /tmp/new-cell-lab
```

This reconstructs and verifies the recorded Zig source hashes. Copy that directory into a disposable, trusted Linux VM supporting io_uring, namespaces, iproute2 with TBF, nftables and util-linux. Work only inside the VM, from the prepared directory. Require non-root user with passwordless sudo for namespace setup, hard nofile ≥65536, four vCPUs with IDs 1 and 2 available. Ubuntu arm64 packages were downloaded using the VM's configured APT indexes and extracted locally, **not installed**. If the exact versions are gone, a replacement is a different run. Compare package and executable digests with `build.log` before attributing outcomes to the same builds.

```bash
set -euo pipefail
uname -a; python3 --version; zig version
apt-get download nginx=1.28.3-2ubuntu1.16 libnginx-mod-stream=1.28.3-2ubuntu1.16
mkdir pkg
for d in *.deb; do dpkg-deb -x "$d" pkg; done
sha256sum *.deb pkg/usr/sbin/nginx pkg/usr/lib/nginx/modules/ngx_stream_module.so
for x in 77d1c36 91636a3 checked groups budget total compact packed; do
  (cd "$x"; zig build --release -Dcommit="$x")
  sha256sum "$x/zig-out/bin/zl4"
done
timeout 20m bash replay.sh /tmp/new-cell-receipts
```

Review the code first. The replay uses isolated network namespaces for each invocation. Only the NAT lab enables forwarding (inside an empty router namespace, two new private veth links, no uplink or default route). No host firewall changes. `isolation.py` performs private network setup as root and launches the binary as the calling UID/GID without supplementary groups. Other proxy invocations drop privileges before the Python driver. `ports.sh` and `packing.py` only vary the automatic port range in new namespaces. No external DNS or backend. The commands are assembled from the separate experiments, not a second end-to-end rerun of the whole script. A per-case timeout is not a passing negative result. `prepare.sh` and the patches reproduce sources, not necessarily byte-identical binaries on a different VM.

## What is in the rows

- **`ports.py`, `ports.sh`, `ports.jsonl`, `checked.jsonl`, `order.jsonl`.** Two explicit backend addresses on loopback (ports 62510/62511), 1 worker, default `max_conns`, 512 buffers, idle expiration disabled. All clients bind explicitly outside the automatic range. Occupy one automatic port, sequentially verify the request, reply, VIP and full tag on every other association, then try another. Observe absence at both backends for 240 ms, counters shortly afterwards, release one port, try a retry and a fresh key in both orders, then recheck an original key. The raw `plain` control makes ordinary nonblocking connects. The main-only `checked.patch` branch rolls back a false boolean, not a complete errno policy. The later `order` run adds `/proc/net/udp` lookup of the released port and reverse ordering; the two earlier logs lack that field. `00000000:0000` is **no connected peer**, not an address zl4 contacted. No attribution of individual CQE errors solely by the timing of counters. Earlier launcher preflight failed reading `/proc/1/ns/net` as non-root; verification now occurs in the new namespace before dropping privileges.
- **`packing.py`, `packing.jsonl`.** Standalone Python socket experiment, **not** a modified zl4. With 64 automatic ports and 192 client sockets, ordinary nonblocking connected sockets compete against explicitly bound unconnected sockets keyed with the exact backend endpoint. Each active pair is unique. Route choice is fixed by the harness, not decoded from data. All associations stay alive for two differently shuffled waves, with empty and tagged nonempty replies. Counts are original admitted clients, not replies; all admitted received both. No churn, late reply after reuse, error or throughput test. `skew` sends 173 to one endpoint and 19 to the other.
- **`nat.py`, `nat.jsonl`.** Linux NAT path, not a socket proxy, two invocations. The driver owns test endpoints; independent short-lived `nft` processes commit changes. Each uses a fresh router/client/backend topology; A and B differ by port. Verify reverse source address and exact payload on both paths. The intentionally failed transaction includes a nonexistent chain; new probes must still reach A. Swap A → B → A, observe first packets after closing B on 32 still-bound paths with 300 ms of quiet at A, and verify another working path. No conntrack deletion test or assertion about indefinite failure. The initial harness selected a closed descriptor in its last positive control and errored; removed that descriptor and reran both full sequences.
- **`inherit.py`, `inherit.jsonl`.** New Python process inherits a working listening socket across exec and either closes its descriptor or shuts down the underlying socket first. Parent probes `SO_ACCEPTCONN` and tries a full exchange. No zl4 process in this experiment.
- **`reference.py`, `reference.jsonl`.** Real Ubuntu NGINX 1.28.3 stream, one worker, and unmodified main. Reply-size test on IPv4 with one fresh client per size. `null` means none observed within 250 ms, not proof of a kernel drop. NGINX HUP reloads are separate from size tests. Confirm the current tuple twice, then compare a no-HUP delay, an identical-config HUP and two HUPs changing backend. Probe after a new-worker startup log and 350 ms settle. `before` and `after` record backend index and observed proxy source port; `fresh` records new clients' backend indices. No claim about TCP reload or packet loss during the transition.
- **`isolation.py` and the nine shaped logs below.** Real proxies; only the returning UDP path goes over the rate-limited veth. A separate quiet TCP backend has already accepted when the harness starts its timer, writes a single byte and sends a quiet UDP request on an unrelated port. `rtt_ms` ends at the respective exact response, excludes TCP connect and includes harness scheduling. Slow UDP clients verify the entire packet, index, endpoint, recipient and absence of duplicates during the observation window. No order check. No pressure relief before collection ends. `seen` is an index set, **not** arrival order. `udp_packets_down` includes a warmup and the quiet probe. `count - len(seen)` can include datagrams not received by the proxy. Missing is not a local shed unless a counter supports that interpretation. All TBF drop observations were zero. A duration above the tested window is not ruled out.

| Log | Contrast |
|---|---|
| `isolation` | `77d1c36` vs `groups` ABBA per dose. One slow listener, 4 clients, 33/51/67 replies at 1,200 B, 256 kbit/s TBF, UDP idle 500 ms, also 67 at 5 s. `sndbuf 1` intentionally small. The shared 64 × 4 KiB arena becomes two 32-buffer groups with independent wait lists, same ring and payload bytes. |
| `budget`, `two` | `budget`: 48 outstanding buffer-bearing replies per listener. `two`: two busy listeners, 99 total, 5 s idle. `total`: 48 shared across the two busy listeners combined. Diagnostic listener positions only. |
| `compact`, `packed` | 32 × 4 KiB RX plus 80 × 1,536 B fixed records (`compact`), then 256 × 512 B contiguous blocks (`packed`) for **copies** of bulk UDP payloads. Up to 16 RX buffers may also be held directly by those replies. Respectively 248 and 256 KiB of payload storage, vs 256 KiB stock, not equal RSS/kernel memory. `spill_held` counts copies, not blocks. The compact class boundary negative control uses 1,600 B and a larger qdisc burst (3,000 vs 1,540 B); compare that case within size. `packed` is a lab allocator for this geometry only; no generic allocator or instrumentation compatibility claim. |
| `compare`, `default-send` | NGINX stream without master and one worker, versus packed at 99 and tiny send buffer; then all three including main without socket buffer overrides. Same wire workload, **not** memory- or feature-matched implementations. |
| `deeper` | 12 clients, 275/323 total, 1,200 B, 1,024 kbit/s, no send-buffer override, 5 s idle, two busy listeners. Mirrored order NGINX, main, packed, packed, main, NGINX. Default **send buffers**, not default arena. |
| `timing` | At 323, request `sndbuf 262144` on the two busy listeners (zl4 also applies the setting to upstream sockets), then default. Separate order main, packed, NGINX, NGINX, packed, main. `by_ms` counts observations by wall time from burst start, not protocol-specific deadlines or post-hoc throughput percentiles. Read time includes harness delay. No inference of effective socket allocation from requested size. |

`isolation.py` evolved by adding independent profiles (`--two`, `--large`, NGINX, `--stock-send`, longer bursts, `--tune`, and `by_ms`). Earlier rows retain the smaller output schemas. The archived checks use only fields in the actual logs. The qdisc, default socket and client counts all matter. The pressure probes are finite conditional outcomes, not an unbiased sweep.

**`cost.py`, `cost.jsonl`.** Separate unshaped closed-loop sanity check, one process per run, proxy on vCPU 1 (including helpers), client/backend harness on 2. Twelve persistent clients per batch; wait for all echoes. 100 warm-up + 4,000 measured rounds. `user+system` is child time **including** process start/exit and warm-up, divided by all 49,200 exchanges; excludes separate kernel threads and controller, not cycles or fleet cost. `round_p99_us` is a within-process batch statistic, not client request p99. Max RSS is from `getrusage` for the child including pre-exec and is not a comparable working set. Three rotated runs per implementation × size. No saturation, NIC or billable performance result.
