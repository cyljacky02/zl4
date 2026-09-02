# 2026-09-02 Linode rental: A3, knobs leftovers, kernel A/B, and the three-way

One rental, four programs (issues #39 and #40) — which is why this directory
is named for the rental rather than #40's `<date>-threeway/`: the three-way
shares the rental with the #39 programs, and splitting one sitting's logs
across two directories would hide that every number came from the same box
in the same hours. The harness is `bench/*.sh` at cc72440, not copied here. Environment: Linode sg-sin-2,
`g6-dedicated-16` proxy (16 cores) + `g6-dedicated-32` load host (32 cores),
Debian 13 (6.12.88+deb13; the A/B half boots trixie-backports 7.1.8+deb13),
virtio-net over VPC (10.7.0.2 proxy, 10.7.0.3 load), W=8 workers, 12 backends
+ 16 generators each on its own core. zl4 @ cc72440, nginx 1.26.3 with
`libnginx-mod-stream`, haproxy 3.0.11. Total meter ≈ 2¼ h ≈ $2.90; teardown
verified back to the keep-list.

Every log here is the FULL per-run output (the `*-full.log` files carry every
generator's own line, per-CPU softirq deltas, and the DIST scrapes); the
`*.log` files are the aggregated views with medians and min-max. Nothing was
recomputed after the fact — the tables in the issues and the research note
quote these files.

## Files

| file(s) | program | driver |
|---|---|---|
| `a3-c48*`, `a3-c192*` | A3 connection-distribution, `affinity` vs `ports` at 48 and 192 conns/generator, `CONNDIST=1` | `nic-rounds.sh`, 4 rounds each |
| `nd100*`, `nd200*` | `napidefer` vs clean comparator `defer` at 100 and 200 µs (+`stock`) | `nic-rounds.sh`, 3 rounds each |
| `load50*`, `load200*` | busy-poll window under load (`stock napi defer` @50, `stock napi` @200), loads 48 and 256 | `nic-load.sh` |
| `tw-rr48*`, `tw-rr256*` | three-way rr at the standard and past-knee load points, 6.12 | `threeway-rounds.sh`, 3 rounds |
| `tw-churn*` (superseded), `tw-churn2*` | three-way churn; the first run is the TIME_WAIT failure, kept as the record of it | same |
| `tw-bulk*` (superseded), `tw-bulk2*` | three-way bulk; the first run tripped the no-usable-window guard at 2 GB, kept likewise | same |
| `ab612*`, `ab718*`, `ab612b*` | kernel A/B: zl4 `stock` on 6.12 (pre-reboot anchor), 7.1.8, and 6.12 again fresh-boot | `nic-rounds.sh`, 3 rounds each |
| `tw-rr48-k718*` | three-way rr repeated on 7.1.8 (secondary) | `threeway-rounds.sh` |
| `threeway-zl4.conf`, `threeway-nginx.conf`, `threeway-haproxy.cfg` | the contender configs as run | regenerated from cc72440's templates (see `CONFIGS-NOTE.txt`: the proxy's /tmp copies were lost to the A/B reboot; generation is deterministic in W=8, BACKENDS=12, BE_HOST=10.7.0.3) |

## Environment facts that gate reproduction

- **churn needs `tcp_tw_reuse=1` and a wide `ip_local_port_range` on BOTH
  hosts.** Without them every contender drowned in TIME_WAIT at ~27k conn/s
  (15–25k errors per run, p50 above 100 ms — `tw-churn-full.log` is the
  record). Applied identically for all contenders; zero drops after.
- **bulk is link-bound on this rig**: all three contenders relay the same
  ~883 MB/s (±2%) at 16–22% proxy CPU (the aggregated `tw-bulk2` runs). Throughput cannot separate them; the
  per-core column is the whole comparison. Transfers must be sized so a run
  outlasts the 1-second reporting floor (`BULK_MB=1024`; 2 GB total tripped
  the guard, loudly, in `tw-bulk-full.log`).
- Debian's nginx ships `stream` as a dynamic module: `libnginx-mod-stream`
  is required, `nginx` alone fails at `load_module`.
- Proxy-host `somaxconn=16384` must be set (threeway.sh does; a reboot
  resets it) or Debian's 4096 silently clamps every contender's backlog.
- Boot-to-boot drift on the SAME kernel is large: the two 6.12 `stock`
  anchors' per-core medians are 44,903 (`ab612`) and 33,719 (`ab612b`) —
  25% apart measured downward, 33% upward. Nothing in this directory is
  comparable across boots or hours; every quoted gap is within one
  interleaved rotation.
