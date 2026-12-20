# Process / Wire gate: whole datagrams and reply identity (#186)

The acceptance seam of #167 for UDP wire semantics. `udp_gate.py` runs the real
`zl4` binary, unprivileged, in fresh anonymous network namespaces, and judges it
only by what independent peers observe. The proxy's counters are a second
witness: they can make a result contradictory, never excuse a missing datagram.

| File | What it is |
|---|---|
| `udp_gate.py` | The gate. Phases `wire`, `refusal`, `pressure`. Writes one JSON record per check. |
| `reference_relay.py` | A second, independent relay (Python, `IP_PKTINFO`/`IPV6_PKTINFO`). The gate must pass it. `--plant NAME` injects one defect. Not a product. |
| `selftest.py` | The gate's own negative and positive controls: the clean relay must pass; each of seven plants must fail for its stated reason. |
| `summarize.py` | Per-case pass/fail table and the observations a run records but does not judge. |
| `prepare.sh` | On the host, at the repo root: source trees for the baseline, the #164 head and the `trial` diagnostic, plus these scripts, in a new directory. |
| `guest-build.sh`, `gate.sh`, `full.sh` | In the guest: build `-j2` under the lab lock; run one gate invocation; run the whole matrix. |

## What the gate checks

**wire** (2 workers, `buffer_size 4096`). Namespaces C (clients) — R (router) == H (proxy) — S (servers). H has a primary and a secondary (VIP) address on net A, an address on net B whose return route leaves by net A, an AnyIP prefix, and `fe80::1` on net A that R reaches with a scope.

- Listeners: wildcard `0.0.0.0`, `[::]` (dual-stack), `[::ffff:0.0.0.0]`; bound IPv4, IPv6, IPv4-mapped and scoped link-local; a sibling bound on the primary.
- Every way of reaching each listener (primary, VIP, other interface, AnyIP, mapped, link-local), unconnected (to see a wrong source) and connected (as real clients are).
- One persistent client socket reaching every VIP at once, beside a sibling client and a sibling listener, replies answered in reverse order.
- Empty, 1, 12, limit−1 and exact-limit datagrams both ways; limit+1 and the IP maximum must arrive nowhere, and the session must work afterwards. The limits are those the proxy declares at start, bounded by the documented contract (`buffer_size − 112 ≤ request ≤ buffer_size`, reply `= buffer_size`).
- Each datagram: exact bytes and length, the socket it reached, source address, port and scope. Anything else arriving anywhere is a duplicate or a foreign frame.
- `zl4_udp_oversized` must equal the over-limit datagrams dropped on the wire; no I/O errors.
- Group destinations (#165) are sent last and **recorded, not judged**.

**refusal** (#150): `proxy_protocol v1|v2` on a UDP listener must exit 2 and leave its port free; a control without it must start.

**pressure**: the supported-kernel comparison of `docs/research/2026-12-19-udp-contracts.md` (c24d70a), rebuilt: `small` (6 clients × 54 × 1,200 B, `sndbuf 1`, 1 Mbit/s TBF), `vip` (one client × 6 VIPs), `bound` (bound listener), `defaults` (128 × 60, default knobs, 10 Mbit/s). Each runs first without shaping (the no-pressure control), then shaped. A missing, altered, misdirected or duplicated reply fails **even when the counters account for it**.

**Preconditions make a run invalid (exit 2), never a pass**: binary digest, `-V` commit, kernel release and boot id; every routing path proven by plain sockets first; observers dropped nothing (`/proc/net/udp` drops); pressure engaged (`bufs_held` sampled), whole burst taken in, no qdisc loss; `sch_tbf` already loaded (the gate does not load kernel modules unless `--allow-module-autoload`). A phase not run is reported, and the status is then invalid. No check infers UDP ordering.

## Run

```bash
bash bench/wire/prepare.sh /tmp/zl4-186-NEW           # host, repo root
# copy the directory into a disposable Linux guest, then there:
bash guest-build.sh "$ZIG" "$PWD"
bash full.sh "$PWD"                                     # selftest + every build, all phases
python3 summarize.py out/*.jsonl
```

One invocation by hand: `sudo -n timeout 900 unshare -n python3 -IB udp_gate.py --binary B/zig-out/bin/zl4 --out run.jsonl --expect-kernel "$(uname -r)" --expect-version "(B)"`. Root is needed only for namespace setup; the proxy runs as `$SUDO_UID` with no supplementary groups. Nothing outside the namespaces it creates is changed.

Evidence of the first runs: `docs/research/data/2026-12-20-issue186-wire-gate/`.
