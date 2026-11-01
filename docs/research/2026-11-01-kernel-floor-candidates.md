# Kernel floor candidates (6.1, 6.6, 6.12, 6.18, 7.0) and a recommended kernel, from primary sources (2026-11-01)

This is input for the owner's decision. It does not make the decision. The
owner's framing on 2026-11-01 has two parts. The **floor** is the oldest
kernel zl4 supports and CI-tests. The **recommended kernel** is where zl4
gets every feature and where performance is measured. Any feature above the
floor becomes an opt-in knob. zl4 refuses that knob at startup on a kernel
that lacks it, which is already how `recv_bundle`, `napi_busy_poll` and
`napi_tracking static` work (`src/worker.zig:328-353`). For each candidate
floor, this note says which zl4 features exist there and which zl4-relevant
io_uring fixes reach each stable line.

**Decided the same day: ADR-0027.**

- The floor is 6.12. The recommended kernel is 6.18.y ≥ 6.18.60.
- Startup checks capabilities, not `uname`.
- Implementation: #99.

Out of scope:
- The distro, LTS end-of-life, io_uring-availability and CI-infrastructure
  matrix. It is in `docs/research/2026-11-01-kernel-support-matrix.md`.
- Memlock accounting, which is frozen under Issue 77 (ADR-0017).
- Zero-copy notification slots, settled by ADR-0026.

Tags:
- **[uapi]**: the symbol is present or absent in
  `include/uapi/linux/io_uring.h` at the named tag.
- **[src]**: I read the source at the named tag or branch.
- **[commit]**: a commit message says it.
- **[merge]**: Linus's merge of Jens Axboe's pull request says it.
- **[ChangeLog]**: the upstream SHA is in the kernel.org stable ChangeLog for
  that release.
- **[api]**: output from a vendor API or registry.
- **[inferred]**: my own deduction, not stated in any source.

Anything I could not verify is listed at the end.

Source snapshots, all fetched 2026-10-31 and 2026-11-01. The kernel.org state
is as of 2026-10-31 18:09 UTC.

- `include/uapi/linux/io_uring.h` at every tag from v5.19 through v6.19 and
  v7.0 through v7.3, fetched from git.kernel.org.
- The same header at four stable branch tips, from the gregkh/linux GitHub
  mirror: linux-6.1.y (6.1.191), linux-6.6.y (6.6.161), linux-6.12.y
  (6.12.115) and linux-6.18.y (6.18.60).
- Kernel source at the tags named inline: `io_uring/{kbuf,net,napi,poll,opdef,io_uring,cmd_net,loop,bpf-ops}.c`,
  `io_uring/Kconfig`, `fs/file.c`, `kernel/bpf/syscall.c`,
  `net/core/netdev_rx_queue.c`, `drivers/net/virtio_net.c` and four
  zcrx-capable drivers. These came from the torvalds/linux GitHub mirror,
  because git.kernel.org stopped answering during the session.
- Commit containment: the GitHub compare API. A commit is in a tag when
  `compare/<tag>...<sha>` reports `behind` or `identical`.
- Stable placement: a binary search over the gregkh/linux tags, run the same
  way, gave the first release containing each backport. I then found the
  upstream SHA in that release's ChangeLog on cdn.kernel.org. Every
  stable-line placement in §4 passed both checks.
- Ubuntu sources:
  - the Launchpad API, for published `linux`, `linux-azure`, `linux-hwe-*` and
    `linux-oem-*` sources;
  - ubuntu.com/kernel/lifecycle;
  - the kernel git trees on git.launchpad.net.
- Fedora: Bodhi.
- GitHub runners: the actions/runner-images READMEs and announcement issues.
- Linode: the public `/v4/images` and `/v4/linode/kernels` API, and Akamai
  techdocs.
- Debian: the ftp-master madison API.

## Headline findings

1. **The README's kernel table is wrong in four places. Today's code is a 6.1
   program, not a 5.19 or 6.0 one.**
   - Multishot receive arrived in 6.0, not 5.19.
   - `IORING_SETUP_DEFER_TASKRUN` arrived in 6.1, not 6.0.
   - The UDP reply path sends with an address on plain `IORING_OP_SEND`. That
     arrived in 6.1, not 6.0. v6.0's `io_sendmsg_prep` rejects any non-zero
     `addr2` with `-EINVAL`.
   - `IORING_REGISTER_NAPI` arrived in 6.9, not 6.8. The 6.8 figure also
     appears in `config.zig`, `sys.zig` and a `worker.zig` error string.
   - **[uapi + src + commit]** (§2)
2. **Every feature zl4 has today exists from 6.13 on.**
   - 6.18 is the oldest candidate floor at which no current knob would be
     refused.
   - 6.12.y lacks only `napi_tracking static`. It was never backported and is
     absent at 6.12.115.
   - 6.6.y and 6.1.y lack `recv_bundle` and all of NAPI.
   - All five candidates carry the core path and SEND_ZC/SENDMSG_ZC with usage
     reporting. 6.1.y has had usage reporting since 6.1.2. So the basic-ring
     fallback and the `zc_unreported` downgrade path are dead code at every
     candidate floor. (§3)
3. **A stable line is not its .0 release.**
   - 6.12.y gained the following:

     | Release | Change |
     |---|---|
     | 6.12.36 | The 6.15/6.16 recv-bundle rework |
     | 6.12.81 | Bundles over incremental rings |
     | 6.12.90 | A 7.1 uAPI field, `io_uring_buf_reg.min_left` |
     | 6.12.94 | The no-write-back fix |
   - 6.1.y gained `IORING_SEND_ZC_REPORT_USAGE` at 6.1.2.
   - Ubuntu's 7.0 differs from build to build. The 26.04 GA kernel,
     7.0.0-14.14, writes truncated bundle lengths back; 7.0.0-42.42 does not.
   - So a floor has to name a sublevel, and feature gates have to stay probes.
     **[ChangeLog + src]**
4. **The bundle truncation write-back was unchanged through mainline v7.0.**
   - v7.0 has `WRITE_ONCE(buf->len, len)` at `io_uring/kbuf.c:308`.
   - Commit [`70f4886bcbb9`][70f4886] removed it, and it first ships in
     **v7.1**. The repo note's placement at 7.1 is right.
   - In the stable lines it arrived at **6.12.94, 6.18.36 and 7.0.13**.
   - ADR-0020's and `src/bufring.zig:210`'s "through 6.17.y" understates how
     long the write-back lasted.
   - The fix's own commit message prescribes the `min(entry.len, remaining)`
     walk that `bufring.zig` already does. (§4.1)
5. **An October 2026 batch of io_uring robustness fixes reached the LTS lines
   on 2026-10-30.** The series is Josef Bacik's, merged for 7.4.
   - It is in 6.1.191, 6.6.161, 6.12.115, 6.18.60 and 7.2.14.
   - Only part of it is in 7.3.1.
   - Markers for it are absent from Ubuntu's current 7.0.0-42.42.
   - It includes fixes for lost multishot poll wakeups, which reach all four
     LTS lines.
   - It includes a NAPI fix showing that dynamic tracking's 60 s expiry never
     worked. The README and `config.zig` both claim that expiry. The timeout
     was about eight years at HZ=1000, so before the fix (6.12.115, 6.18.60,
     7.2.14) "every id that a socket of the ring ever had keeps being polled".
     **[commit + ChangeLog]**
6. **GitHub's hosted Ubuntu runners now boot only 7.0 (and, until its
   retirement, 6.8).**
   - `ubuntu-24.04` and `ubuntu-26.04` both boot `7.0.0-1017-azure`.
     `ubuntu-24.04` moved off `6.17.0-1022-azure` with image 20261026.354.1.
   - `ubuntu-22.04` (6.8) is being retired.
   - No hosted runner boots 6.1, 6.6, 6.12 or 6.18.
   - Upstream 7.0.y is end-of-life: its last release was 7.0.14 on 2026-06-27.
     7.0 lives on as Ubuntu 26.04's kernel, supported to May 2031.
   - **[api + kernel.org]** (§1)
7. **The "7.1 BPF event loop" is Pavel Begunkov's `io_uring_bpf_ops` struct_ops
   with a `loop_step` callback, first in v7.1.**
   - It needs no custom kernel config on a BTF-enabled distro kernel.
     `CONFIG_IO_URING_BPF_OPS` is `def_bool y`, and Ubuntu 26.10 sets it.
   - It does need `CAP_BPF` + `CAP_PERFMON`, or a BPF token that grants them.
     So an unprivileged process cannot use it.
   - ADR-0011 prices its ceiling for zl4 at about 2%. (§6.1)
8. **ADR-0012 and ADR-0022 both hold.**
   - ADR-0012: through v7.3 and current master, accept still has no
     provided-buffer variant. 6.19 adds an asynchronous getpeername,
     `SOCKET_URING_OP_GETSOCKNAME` with `optlen = 1`.
   - ADR-0022: `expand_fdtable()` still calls `synchronize_rcu()` whenever the
     fd table is shared. The code is identical at v6.17, v7.0, v7.3 and
     master. (§7)
9. **Zero-copy receive (zcrx) is unreachable on the rental fleet at every
   floor.** `virtio_net` has no `queue_mgmt_ops` at v7.0 or v7.3, and
   attaching the memory provider returns `-EOPNOTSUPP` without them.
   **[src]**

## 1. Kernels in zl4's environments (as of 2026-10-31)

### 1.1 kernel.org

[releases.json][rel] lists these lines:

| Line | Release | Date |
|---|---|---|
| mainline | 7.3 | 2026-10-18 |
| stable | 7.3.1 | 2026-10-30 |
| stable | 7.2.14 | 2026-10-30 |
| longterm | 6.18.60 | 2026-10-30 |
| longterm | 6.12.115 | 2026-10-30 |
| longterm | 6.6.161 | 2026-10-30 |
| longterm | 6.1.191 | 2026-10-30 |
| longterm | 5.15.224 | 2026-10-30 |
| longterm | 5.10.273 | 2026-10-30 |

7.0 and 7.1 are no longer listed. The [v7.x directory][cdn7] shows their last
releases:

| Line | Last release | Date |
|---|---|---|
| 7.0.y | 7.0.14 | 2026-06-27 |
| 7.1.y | 7.1.13 | 2026-09-02 |

Upstream tarball timestamps, in UTC:

| Release | Date |
|---|---|
| 6.1 | 2022-12-12 |
| 6.6 | 2023-10-30 |
| 6.12 | 2024-11-18 |
| 6.18 | 2025-12-01 |
| 6.19 | 2026-02-09 |
| 7.0 | 2026-04-13 |
| 7.1 | 2026-06-14 |
| 7.2 | 2026-08-17 |
| 7.3 | 2026-10-19 |

The 7.4 merge window is open. Jens's [`for-7.4/io_uring-20261021`][m7.4] pull
was merged on 2026-10-24, but there is no v7.4-rc1 tag yet. Any "master"
placement in this note means "in Linus's tree after v7.3, expected in 7.4".

### 1.2 Ubuntu 26.04 LTS and 26.10

From the Launchpad API:
- 26.04 "resolute" was released on 2026-04-23. Its release pocket carries
  `linux` 7.0.0-14.14, published 2026-04-15. The current
  `resolute-updates` build is 7.0.0-42.42, published 2026-10-28.
  **[api: [lp-resolute]]**
- 26.10 "stonking" was released on 2026-10-15. It ships `linux` 7.3.0-9.9,
  and 7.3.0-10.10 is in updates. **[api: [lp-series], [lp-stonking]]**

The [Ubuntu kernel lifecycle page][ublc] has this table:

| Kernel | Ubuntu | Released | Standard security maintenance ends |
|---|---|---|---|
| 7.0 | 26.04.0 LTS | Apr 2026 | May 2031 (ESM May 2036) |
| 7.0 | 24.04.5 LTS (HWE) | Jul 2026 | May 2029 |
| 7.3 | 26.10 | Oct 2026 | Jul 2027 |

The 26.04 HWE plan is not published yet:
- The lifecycle page has no 26.04 HWE row.
- Launchpad has no `linux-hwe-7.3` source for resolute. There is a
  `linux-oem-7.3` in resolute-proposed, but that is the OEM track, not HWE.
  **[api]**
- The page says the 16.04, 18.04, 20.04, 22.04 and 24.04 HWE stacks follow
  the Rolling Update Model. If 26.04 does the same, its first HWE kernel would
  be 26.10's 7.3. That is **[inferred]**, not stated anywhere for 26.04.

Two Ubuntu builds that zl4 actually meets were read at their tags, not
assumed from their version number:

| Build | Where zl4 meets it | Bundle write-back | Oct-2026 markers |
|---|---|---|---|
| 26.04 GA, 7.0.0-14.14 | the 26.04 release-pocket kernel | **present** (`kbuf.c:308`) | n/a |
| 7.0.0-42.42 (resolute-updates) | current 26.04 | removed | absent: `(__u16)(head + 1)`, `NAPI_TIMEOUT (60 * HZ)`, poll `atomic_cmpxchg` count |
| azure 7.0.0-1017.17 | GitHub hosted runners | removed | wrap fix absent |

Sources: [ub-kbuf-14], [ub-kbuf-42], [ub-napi-42], [ub-poll-42], [az-kbuf].

### 1.3 Fedora

Bodhi lists F43, F44 and F45 as current. All three are on 7.2.

| Release | EOL | Stable kernel | Pushed stable |
|---|---|---|---|
| F43 | 2026-12-02 | `kernel-7.2.13-100.fc43` | 2026-10-28 |
| F44 | 2027-06-02 | `kernel-7.2.13-200.fc44` | 2026-10-28 |
| F45 | 2027-12-08 | `kernel-7.2.13-300.fc45` | 2026-10-31 |

7.2.14 has been in testing for all three since 2026-10-31.
**[api: [bodhi-rel], [bodhi-k]]**

### 1.4 GitHub-hosted runners

| Label | OS | Kernel | Image | Source |
|---|---|---|---|---|
| `ubuntu-24.04` | 24.04.5 LTS | `7.0.0-1017-azure` | 20261026.354.1 | [ri-2404] |
| `ubuntu-26.04` (and `-arm`) | 26.04.1 LTS | `7.0.0-1017-azure` | 20261026.180.1 | [ri-2604] |
| `ubuntu-22.04` | 22.04.5 LTS | `6.8.0-1070-azure` | 20261026.341.1 | [ri-2204] |

Notes on these images:
- The `ubuntu-24.04` README history shows `6.17.0-1022-azure` through image
  20261023.334.3, readme commit of 2026-10-25. It shows `7.0.0-1017-azure`
  from image 20261026.354.1, readme commit of 2026-10-28.
- This is the HWE move recorded in §1.2. The repo saw the same kernel in a
  test.yml run on 2026-10-30 (`bench/EVIDENCE.md:542`).
- `ubuntu-26.04` went GA on 2026-09-17 ([#14747][ri-14747]).
- `ubuntu-latest` moves to 26.04 between 2026-10-19 and 2026-11-19
  ([#14748][ri-14748]).
- The 22.04 images "will begin deprecation on September 17th and will be
  fully unsupported by April 17th" ([#14254][ri-14254], opened 2026-06-16).

So a stock hosted runner can CI-test 7.0, and 6.8 until April 2027. Testing
any of 6.1, 6.6, 6.12 or 6.18 needs CI infrastructure beyond stock runners.
That belongs to the support-matrix note. **[inferred from the table]**

### 1.5 Akamai/Linode

The public image list from [`/v4/images`][li-img], excluding deprecated
images:

| Family | Images |
|---|---|
| Debian | 12, 13 (plus Kubernetes builds on 13) |
| Ubuntu | 22.04, 24.04, 26.04 LTS (image created 2026-06-09), 26.10 (created 2026-10-30) |
| Fedora | 43, 44 |
| AlmaLinux | 8, 9, 10 |
| Rocky | 8, 9, 10 |
| CentOS Stream | 9, 10 |
| Alpine | 3.21–3.24 |
| Others | Arch, Gentoo, Kali, Slackware 15.0, openSUSE Leap 16.0 |

Debian 11, Fedora 42, Ubuntu 20.04 and Ubuntu 25.10 are marked deprecated.
There is no Fedora 45 image yet.

Each image boots the distribution's own kernel by default. Akamai's
[kernel doc][li-kdoc] says: "Most of the distribution images available use
the upstream distribution-supplied kernel by default". It describes the
default GRUB 2 profile as one that "Uses the upstream distribution-supplied
kernel that's installed on the primary disk". So on Linode:

| Image | Kernel |
|---|---|
| Ubuntu 26.04 | 7.0 (§1.2) |
| Ubuntu 26.10 | 7.3 |
| Fedora 43 and 44 | 7.2.x (§1.3) |
| Debian 13 | 6.12.y |
| Debian 12 | 6.1.y. madison lists `linux` 6.1.176-1 as the newest in bookworm's main archive; madison does not cover the security archive **[api: [madison12]]** |

The repo's Debian 13 rigs recorded `6.12.88+deb13-amd64` in September and
`6.12.113+deb13-amd64` on 2026-10-30
(`docs/research/data/2026-10-30-linode/README.md`). Trixie-backports
supplied `7.1.8+deb13` on the September rigs
(`docs/research/data/2026-09-02-linode/`). madison now lists
`7.2.11-1~bpo13+1` as the newest trixie-backports `linux` **[api: [madison]]**.

Linode also ships its own kernels ([`/v4/linode/kernels`][li-k]):
- "Latest 64 bit" is `7.2.11-x86_64-linode177`, built 2026-10-19.
- The per-line builds are 7.1.9, 7.0.5, 6.15.7, 6.14.3, 6.13.9, 6.10.2,
  6.8.9, 6.7.9, 6.4.9, 6.3.5, 6.2.9, 6.1.10 and 6.0.10. The 6.1.10 build
  dates from 2023-02-08.
- There is no 6.5, 6.6, 6.9, 6.11, 6.12 or 6.16 to 6.19 build. I did not
  check the configs of Linode's kernels (see the end).

## 2. Landing versions of what zl4 uses today

| zl4 use | Kernel interface | First mainline | Evidence | README / code says |
|---|---|---|---|---|
| Buffer arena handed to the kernel (`src/bufring.zig:62`) | `IORING_REGISTER_PBUF_RING` | 5.19 | [uapi v5.19][u5.19] | 5.19 (right) |
| Multishot accept (`src/worker.zig:674`) | `IORING_ACCEPT_MULTISHOT` | 5.19 | [uapi v5.19][u5.19] | not listed |
| TCP multishot receive (`src/tcp.zig:581-583`) | `IORING_RECV_MULTISHOT` | **6.0** | absent from [v5.19][u5.19], present in [v6.0][u6.0]; [`b3fdea6ecb55`][b3fdea6] | README.md:237 says 5.19 (**wrong**) |
| UDP listener multishot `recvmsg` (`src/worker.zig:682-684`) | the same flag on `RECVMSG`, plus `struct io_uring_recvmsg_out` | 6.0 | [uapi v6.0][u6.0]; [`9bb66906f23e`][9bb6690] | 6.0 (right) |
| Ring setup (`src/worker.zig:431`) | `IORING_SETUP_SINGLE_ISSUER` | 6.0 | [`97bbdc06a444`][97bbdc0] | 6.0 (right) |
| Ring setup (`src/worker.zig:431`) | `IORING_SETUP_DEFER_TASKRUN` | **6.1** | absent from [v6.0][u6.0], present in [v6.1][u6.1]; [`c0e0d6ba25f1`][c0e0d6b] | README.md:238 says 6.0 (**wrong**). On 6.0 the modern setup fails and `src/worker.zig:442-451` falls back to a basic ring |
| UDP reply send-with-address (`src/udp.zig:345-350`: `prep_send`, `off` = `addr2`, `splice_fd_in` = `addr_len`) | `addr2`/`addr_len` on plain `IORING_OP_SEND` | **6.1** | v6.0's `io_sendmsg_prep` returns `-EINVAL` on any non-zero `addr2` ([net.c v6.0 L233-238][net6.0]). v6.1 reads it for `IORING_OP_SEND` ([net.c v6.1 L238-246][net6.1]). [`516e82f0e043`][516e82f] | README.md:238 says 6.0 (**wrong**). On 6.0 every UDP reply fails |
| `zerocopy_min` (`src/tcp.zig:874-883`) | `IORING_OP_SEND_ZC` / `IORING_OP_SENDMSG_ZC` | 6.0 / 6.1 | [`06a5464be84e`][06a5464], [`493108d95f14`][493108d] | 6.0 / 6.1 (right) |
| `zl4_zc_copied` (`src/tcp.zig:903`) | `IORING_SEND_ZC_REPORT_USAGE` | 6.2; **6.1.y from 6.1.2** | [uapi v6.2][u6.2]; [`e307e6698165`][e307e66]; [ChangeLog-6.1.2][CL6.1.2] | 6.2. Right for mainline, but the 6.1.y backport is not mentioned |
| `recv_bundle` (`src/tcp.zig:587`, gate at `src/worker.zig:331`) | `IORING_RECVSEND_BUNDLE`, `IORING_FEAT_RECVSEND_BUNDLE` | 6.10 | [uapi v6.10][u6.10]; [`2f9c9515bdfd`][2f9c951] | 6.10 (right) |
| `napi_busy_poll`, `napi_prefer_busy_poll` (`src/sys.zig:811`) | `IORING_REGISTER_NAPI`, `struct io_uring_napi` | **6.9** | absent from [v6.8][u6.8], present in [v6.9][u6.9]. [`8d0c12a80cde`][8d0c12a] and [`ef1186c1a875`][ef1186c] are both first in v6.9 | README.md:473/498/516, `src/config.zig:125,139`, `src/sys.zig:792,803,885,908,924` and `src/worker.zig:344` say 6.8 (**wrong**) |
| `napi_tracking static` (`src/sys.zig:840-865`) | `IO_URING_NAPI_TRACKING_STATIC`, `STATIC_ADD_ID` | 6.13 | [uapi v6.13][u6.13]; [`6bf90bd8c58a`][6bf90bd] | 6.13 (right) |
| `reuseport_steer cpu`; static NAPI id probe | `SO_ATTACH_REUSEPORT_CBPF`, `SO_INCOMING_NAPI_ID` | before 6.1 | [`asm-generic/socket.h` v6.1 L85, L94][sock6.1] | (none) |

So zl4 as written needs 6.1, because the UDP path needs 6.1. README.md:21
says "5.19+" and README.md:243 says "6.0 or newer is the practical floor";
both are below what the code needs. On 5.19 there is no multishot receive
for the TCP relay to arm. On 6.0 the ring falls back and UDP replies fail.
**[uapi + src]**

## 3. The candidate floors

### 3.1 zl4 features at each candidate

Each column is the stable line at its current tip. "7.0" means v7.0 and the
Ubuntu 26.04 kernel, whose upstream stable line is EOL. ✓ means present, ✗
means absent (the knob would be refused at startup), and — means the
underlying feature does not exist on that line.

| zl4 feature | 6.1.y (6.1.191) | 6.6.y (6.6.161) | 6.12.y (6.12.115) | 6.18.y (6.18.60) | 7.0 |
|---|---|---|---|---|---|
| Core path: pbuf ring, multishot accept/recv/recvmsg, `SINGLE_ISSUER\|DEFER_TASKRUN`, UDP send-with-address | ✓ | ✓ | ✓ | ✓ | ✓ |
| `zerocopy_min` (SEND_ZC / SENDMSG_ZC) | ✓ | ✓ | ✓ | ✓ | ✓ |
| `zl4_zc_copied` (REPORT_USAGE) | ✓ from 6.1.2 | ✓ | ✓ | ✓ | ✓ |
| `recv_bundle` | ✗ | ✗ | ✓ (sublevel caveats below) | ✓ | ✓ |
| `napi_busy_poll`, `napi_prefer_busy_poll` | ✗ | ✗ | ✓ | ✓ | ✓ |
| `napi_tracking static` | ✗ | ✗ | ✗ (absent at 6.12.115) | ✓ | ✓ |
| `reuseport_steer cpu`, `sqpoll`, `presize_fds` | ✓ | ✓ | ✓ | ✓ | ✓ |
| *Behaviour, not a knob:* inline multishot retry cap of 32 ([`76b367a2d831`][76b367a], v6.8) | ✗ (absent at 6.1.191) | ✓ from 6.6.17 [ChangeLog][CL6.6.17] | ✓ | ✓ | ✓ |
| *Behaviour:* multishot accept loops while the backlog is non-empty (`IORING_CQE_F_SOCK_NONEMPTY` on accept, 6.10) | ✗ | ✗ | ✓ | ✓ | ✓ |
| *Behaviour:* recv-bundle internal retry/append (6.15 rework) | — | — | from 6.12.36 | ✓ | ✓ |
| *Behaviour:* bundle truncation no longer written back (§4.1) | — | — | from 6.12.94 | from 6.18.36 | 7.0.13 and Ubuntu 7.0.0-42.42, but not v7.0 or Ubuntu GA |
| *Behaviour:* NAPI dynamic entries actually expire after 60 s | — | — | from 6.12.115 | from 6.18.60 | no (7.0.y is EOL; marker absent in Ubuntu 7.0.0-42.42) |
| *Behaviour:* `busy_poll_to` silently capped at 10 000 µs ([`df8599ee18c0`][df8599e]) | — | — | from 6.12.114 | from 6.18.33 | from 7.0.10 |
| io_uring backports since 2025-01-01 (gregkh/linux commits touching `io_uring/` that cite an upstream SHA) | 66 | 87 | 184 | 144 (all after 6.18's release) | — |
| Default kernel in the environments checked in §1 | Linode Debian 12 image (bookworm 6.1.y); Linode's own `6.1.10` build (2023) | none of those checked | Linode Debian 13 image (the rental fleet) | none of those checked | GitHub `ubuntu-24.04` and `ubuntu-26.04`, Linode Ubuntu 26.04 image |

Evidence:
- The ✓ and ✗ for knobs come from the uapi grep at each branch tip
  ([6.1.y][st6.1], [6.6.y][st6.6], [6.12.y][st6.12], [6.18.y][st6.18]) and the
  mainline tags.
- The retry-cap row comes from `MULTISHOT_MAX_RETRY` being absent from 6.1.y
  `io_uring/net.c` at its tip and present in 6.6.y.
- The accept row comes from `io_accept` in v6.9 against v6.10.
- The remaining rows come from the ChangeLogs in §4.

### 3.2 Notes per floor

- **6.1.** It keeps the core path and zero-copy. It refuses every NAPI and
  bundle knob. It is the only candidate with no inline multishot retry cap,
  the fairness fix that stops one flooding connection from monopolising a
  worker; 6.6.y took that fix at 6.6.17. On Linode it is the Debian 12
  image's kernel.
- **6.6.** It is the same as 6.1 for zl4's knobs, plus the retry cap and
  `IORING_SETUP_NO_SQARRAY`. None of the environments checked in §1 boots 6.6
  by default. The matrix note covers the other images.
- **6.12.** This is the fleet's kernel. Only `napi_tracking static` would be
  refused. Bundle behaviour depends on the sublevel:

  | Sublevel | Bundle behaviour |
  |---|---|
  | below .36 | vanilla 6.12 bundles |
  | .36 to .93 | 6.15/6.16 semantics, truncated lengths written back to the ring |
  | .94 and later | 6.15/6.16 semantics, no write-back |

  A floor of "6.12" would have to say which. ADR-0020 already notes
  that a 6.12.y below .36 shows a span of 1.0. The 6.12.y branch receives
  io_uring backports heavily: it took 184 since 2025, against 66 for 6.1.y.
- **6.18.** Every current knob is available. At 6.18.60 it also carries every
  §4 fix that zl4 exercises. The only §4 fix it lacks is `b8c2e9e27636`,
  which zl4 never triggers. None of the environments checked in §1 boots it
  by default. Trixie-backports has moved on to 7.2, Linode's kernel list has
  no 6.18 build, and hosted runners boot 7.0.
- **7.0.** It adds the 6.19 and 7.0 items in §5 on top of everything in 6.18.
  Hosted runners and the Linode Ubuntu 26.04 image boot it unmodified.
  Upstream support ended at 7.0.14, so "7.0" means Ubuntu's 7.0.
  - Ubuntu's 7.0 differs from build to build (§1.2).
  - None of the October 2026 batch is in it yet.
  - The fleet's Debian 13 image (6.12) is below this floor, so rentals would
    move to the Ubuntu 26.04 image or to a backports kernel.
  - These consequences are **[inferred]** from §1.

## 4. Stable-line status of zl4-relevant io_uring fixes

Two placement methods are used. For a stable line, a release number means the
upstream SHA is in that release's kernel.org ChangeLog and in no earlier tag.
For mainline, the placement comes from tag containment. "base" means the fix
is already in the line's .0 release. "n/a" means the code being fixed does not
exist on that line: no bundles before 6.10, no NAPI before 6.9, and for
`67c007d6c12d` no `cc34d8330e03`. "absent" means no backport is in the
branch history up to its tip.

| Upstream fix (mainline) | What it fixes, per its commit message | zl4 path | 6.1.y | 6.6.y | 6.12.y | 6.18.y | Other lines |
|---|---|---|---|---|---|---|---|
| [`d63b0e8a628e`][d63b0e8] (v6.14) | multishot with selected buffers: flush the kbuf ring state before waiting again | core receive | [6.1.129][CL6.1.129] | [6.6.78][CL6.6.78] | [6.12.14][CL6.12.14] | base | |
| [`76b367a2d831`][76b367a] (v6.8) | limit inline multishot retries (fairness; 32) | core receive | **absent** | [6.6.17][CL6.6.17] | base | base | |
| [`f6a89bf5278d`][f6a89bf] (v6.15) | multishot accept killed with `-ECANCELED` "even when a socket has been accepted and installed" | multishot accept | [6.1.135][CL6.1.135] | [6.6.88][CL6.6.88] | [6.12.24][CL6.12.24] | base | |
| [`8c8492ca64e7`][8c8492c] (v6.14) and [`c7cafd5b81cc`][c7cafd5] (v6.16) | connect retried on EPOLLERR, then the POLLERR hack moved into `io_connect()` | upstream connect | [6.1.129][CL6.1.129] / [6.1.147][CL6.1.147] | [6.6.78][CL6.6.78] / [6.6.100][CL6.6.100] | [6.12.14][CL6.12.14] / [6.12.40][CL6.12.40] | base | |
| [`a68ed2df7213`][a68ed2d] (v7.0) | multishot recv misses EOF when send and `shutdown()` race, so "the multishot recv can hang forever" | TCP receive | [6.1.175][CL6.1.175] | [6.6.140][CL6.6.140] | [6.12.86][CL6.12.86] | [6.18.20][CL6.18.20] | 7.0: base |
| [`937d38dcacd6`][937d38d] and [`67bb1ad9a517`][67bb1ad] (master) | lost retry wakeup when dropping poll ownership, plus the follow-up for the HUP loop it introduced | every poll-driven multishot | [6.1.191][CL6.1.191] | [6.6.161][CL6.6.161] | [6.12.115][CL6.12.115] | [6.18.60][CL6.18.60] | [7.2.14][CL7.2.14], [7.3.1][CL7.3.1]. No 7.0.y. Ubuntu 7.0.0-42.42 marker absent |
| [`67c007d6c12d`][67c007d] (v6.14) | sendzc double notification flush (refcount underflow) | `zerocopy_min` | n/a | n/a | [6.12.21][CL6.12.21] | base | |
| [`7c71a0af81ba`][7c71a0a] and [`3a08988123c8`][3a08988] (v6.15) | recv-bundle internal retry/append; retry only after a full transfer | `recv_bundle` | n/a | n/a | [6.12.36][CL6.12.36] | base | |
| [`2c7f02321996`][2c7f023], [`51a4598ad5d9`][51a4598], [`178b8ff66ff8`][178b8ff] (v6.16) | `msg_inq > 1`; put only the current transfer's buffers; flag partial maps | `recv_bundle` | n/a | n/a | [6.12.36][CL6.12.36] | base | |
| [`26ec15e4b0c1`][26ec15e] (v6.16) | stop the peek before truncating a non-first end buffer | `recv_bundle` | n/a | n/a | [6.12.35][CL6.12.35] | base | |
| [`b948f9d5d305`][b948f9d] (v7.0) | slab out-of-bounds read in `io_bundle_nbufs()` when `sqe->len > INT_MAX`. zl4 arms with `len = 0`, so it cannot trigger this | `recv_bundle` | n/a | n/a | [6.12.81][CL6.12.81] | [6.18.22][CL6.18.22] | 7.0: base |
| [`70f4886bcbb9`][70f4886] (**v7.1**) | don't write truncated lengths back into the ring (§4.1) | `recv_bundle` | n/a | n/a | [**6.12.94**][CL6.12.94] | [**6.18.36**][CL6.18.36] | [**7.0.13**][CL7.0.13] |
| [`6e773b516150`][6e773b5] (master) | 16-bit wrap in the last-buffer check: a bundle that has received data then fails `-ENOBUFS` and "ends a multishot" | `recv_bundle` (see note) | n/a | n/a | [6.12.115][CL6.12.115] | [6.18.60][CL6.18.60] | [7.2.14][CL7.2.14]; not in 7.3.1 or Ubuntu 7.0.0-42.42 |
| [`8444de681a17`][8444de6] (master) | retried partial bundle/INC receives hand out buffers still being written to | not zl4's path (see note) | n/a | n/a | [6.12.115][CL6.12.115] | [6.18.60][CL6.18.60] | [7.2.14][CL7.2.14]; not in 7.3.1 |
| [`45b3941d09d1`][45b3941] and [`2f3cc8e441c9`][2f3cc8e] (v6.13) | `io_napi_entry` RCU accesses; concurrent timeout accesses | `napi_busy_poll` | n/a | n/a | [6.12.59][CL6.12.59] / [6.12.114][CL6.12.114] | base | |
| [`df8599ee18c0`][df8599e] (v7.1) | caps `busy_poll_to` at 10 ms, silently, with `min(10000, …)` | `napi_busy_poll` | n/a | n/a | [6.12.114][CL6.12.114] | [6.18.33][CL6.18.33] | [7.0.10][CL7.0.10] |
| [`9c151648780d`][9c15164] (master) | dynamic NAPI entries never expire; the timeout was about 8 years at HZ=1000 | `napi_tracking dynamic` | n/a | n/a | [6.12.115][CL6.12.115] | [6.18.60][CL6.18.60] | [7.2.14][CL7.2.14]; not in 7.3.1 or Ubuntu 7.0.0-42.42 |
| [`b8c2e9e27636`][b8c2e9e] (v7.1) | unregister leaves tracked NAPI entries behind | none: zl4 never unregisters mid-flight | n/a | n/a | absent | absent | |

Notes:

- The October batch is large. [ChangeLog-6.12.115][CL6.12.115] has 39
  commits whose subject starts with `io_uring`/`io-wq`, out of 246. The other
  releases:

  | Release | io_uring/io-wq commits |
  |---|---|
  | 6.18.60 | 48 |
  | 6.6.161 | 28 |
  | 6.1.191 | 23 |
  | 7.2.14 | 54 |
  | 7.3.1 | 7 |

  It also touches timeouts, cancellation, io-wq and waits. Those fixes are not
  tabulated here, although zl4 uses `IORING_OP_TIMEOUT` and
  `IORING_OP_LINK_TIMEOUT`. Jens's [7.4 merge message][m7.4] describes it as
  "a big robustness pass over cancelation, io-wq, timeouts, and poll".
- **`6e773b516150`'s reach into zl4 is narrower than its message suggests.**
  - The buggy comparison, `if (head + 1 == tail)`, is in the single-buffer
    selection, `io_ring_buffer_select()` ([kbuf.c v7.0 L206][kbuf7.0-206]).
  - A bundle receive reaches that function only when issued unlocked, from
    io-wq. `io_recv_buf_select()` uses the multi-buffer peek only `if
    (!(issue_flags & IO_URING_F_UNLOCKED) && … BUNDLE)`
    ([net.c v7.0 L1113][net7.0-1113]).
  - `io_recv_finish()` consults `REQ_F_BL_EMPTY` only on the bundle path
    ([L881][net7.0-881]).
  - zl4's pollable TCP sockets on `DEFER_TASKRUN` rings should rarely take the
    io-wq path. **[inferred]**
- **`8444de681a17` and its predecessor `41b70df5b38b` guard a retry that only
  `MSG_WAITALL` enables.** `io_net_retry()` returns false without it
  ([net.c v7.0 L153-158][net7.0-153]). Multishot receive rejects `MSG_WAITALL`
  ([L812][net7.0-812]), and zl4 arms with `rw_flags = 0`
  (`src/tcp.zig:581-582`). **[src]**
- **`df8599ee18c0` clamps instead of failing.** A `napi_busy_poll` above
  10000 µs is accepted and reduced to 10 ms on the kernels listed. If the
  refuse-at-startup policy should cover values as well as features, zl4
  would have to check this itself. **[src: the commit's diff]**
- **NAPI documentation drift.** The 60 s expiry described in README.md:498-499,
  `src/config.zig:139-140` and `src/sys.zig:798,845` is what the code
  intended, not what kernels before the fix did.
  - v7.0 defines `NAPI_TIMEOUT (60 * SEC_CONVERSION)`
    ([napi.c L9][napi7.0]) and adds it to `jiffies` (L55, L65).
  - `SEC_CONVERSION` is HZ scaled by 2^`SEC_JIFFIE_SC` ([jiffies.h L415]).
  - The commit message states the consequence: "So entries are never removed".
  - **[src + commit]**

### 4.1 The bundle truncation write-back, by version

The behaviour comes from `io_ring_buffers_peek()` in `io_uring/kbuf.c`.
When a peeked entry is longer than the remaining `max_len` on a
non-incremental ring, the kernel truncates it. Since 6.16 (`26ec15e4b0c1`) a
non-first entry makes the peek `break` instead. The first entry is still
truncated, and its new length is written into the shared ring:

| Kernel | Write-back of the truncated first entry | Source |
|---|---|---|
| v6.16, v6.17, v6.18 | `buf->len = len;` | [L277][kbuf6.16], [L283][kbuf6.17], [L294][kbuf6.18] |
| v6.19 | `WRITE_ONCE(buf->len, len);` | [L294][kbuf6.19] |
| **v7.0** | `WRITE_ONCE(buf->len, len);` | [**L308**][kbuf7.0] |
| v7.1 and later | removed | [kbuf.c v7.1][kbuf7.1]; [`70f4886bcbb9`][70f4886] |
| 6.12.y | removed from **6.12.94** | [ChangeLog][CL6.12.94]; tip source [st6.12-kbuf] |
| 6.18.y | removed from **6.18.36** | [ChangeLog][CL6.18.36] |
| 7.0.y (EOL) | removed from **7.0.13** | [ChangeLog][CL7.0.13] |
| Ubuntu 7.0.0-14.14 (26.04 GA) | **present** | [ub-kbuf-14] |
| Ubuntu 7.0.0-42.42 and azure 7.0.0-1017.17 | removed | [ub-kbuf-42], [az-kbuf] |
| 6.1.y, 6.6.y | n/a (no bundles) | [st6.1], [st6.6] |

**Answer.** The write-back did not change between 6.18 and 7.0. 6.19 only
turned the store into `WRITE_ONCE`. It was removed in mainline 7.1 by
[`70f4886bcbb9`][70f4886], "io_uring/kbuf: don't truncate end buffer for
bundles". That commit was committed on 2026-06-07, carries Cc: stable and
"Fixes: 35c8711c8fc4". The repo's research note placed it at 7.1, and the
containment check confirms it: in v7.1, not in v7.0.

The commit message is also the contract `bufring.zig` already follows:
"applications iterating bundle receives must always use the minimum size of
the buffer length and the remaining number of bytes in the bundle".

zl4 can still meet the write-back because it arms bundles with `sqe->len = 0`
(`src/tcp.zig:581`). The peek's `max_len` then comes from `msg_inq`. On the
kernels above, an arrival smaller than one buffer shrinks the first ring
entry in place, until zl4 republishes that buffer at full size.
**[src + inferred]**

The `bufring.zig` shadow head and walk are correct on every version. Two
statements are now out of date:
- ADR-0020's opening paragraph says "kernels through 6.17.y".
- `src/bufring.zig:210` says the same.

Both should read: "mainline through v7.0, and stable lines before 6.12.94,
6.18.36 and 7.0.13". This note does not edit either one.

## 5. io_uring and networking features from 6.0 through 7.0, as they bear on zl4

First mainline release from the uapi grep at every tag, with the introducing
commit. The release summaries come from Jens's pull requests as merged by
Linus:

| Release | Merge | Release | Merge |
|---|---|---|---|
| 6.18 | [m6.18] | 7.2 | [m7.2] |
| 6.19 | [m6.19] | 7.3 | [m7.3] |
| 7.0 | [m7.0], [m7.0z], [m7.0b] | 7.4 | [m7.4] |
| 7.1 | [m7.1] | | |

| Feature | Mainline | Mechanism | Source | Bearing on zl4 |
|---|---|---|---|---|
| `IORING_SETUP_NO_MMAP`, `IORING_SETUP_REGISTERED_FD_ONLY` | 6.5 | user-allocated rings and SQEs; the ring fd is registered and never installed | [`03d89a2de25b`][03d89a2], [`6e76ac595855`][6e76ac5] | none measured. zl4 uses `std`'s mmap'd rings |
| `IORING_SETUP_NO_SQARRAY` | 6.6 | removes the SQ index indirection | [`2af89abda7d9`][2af89ab] | ring overhead (ADR-0011) |
| `SOCKET_URING_OP_SIOCINQ/SIOCOUTQ` | 6.6 | socket ioctls as `uring_cmd` | [`8e9fad0e70b7`][8e9fad0] | none |
| `SOCKET_URING_OP_GETSOCKOPT/SETSOCKOPT` | 6.7 | sockopts as `uring_cmd` | [`a5d2f99aff6b`][a5d2f99], [`4232c6e349f3`][4232c6e] | startup only, so none |
| `IORING_REGISTER_PBUF_STATUS` | 6.8 | returns the kernel's head for a buffer ring | [`d293b1a89694`][d293b1a] | a debug cross-check for the shadow head. It is not a replacement, because it is a syscall snapshot, not per-CQE |
| Inline multishot retry cap | 6.8 | at most 32 inline retries, then a requeue | [`76b367a2d831`][76b367a] | fairness. See §3.1 for 6.1.y |
| `IORING_REGISTER_NAPI` | 6.9 | NAPI busy poll, dynamic tracking | [`8d0c12a80cde`][8d0c12a], [`ef1186c1a875`][ef1186c] | `napi_busy_poll` |
| `IORING_RECVSEND_BUNDLE` (send and recv) | 6.10 | one CQE spans several provided buffers | [`2f9c9515bdfd`][2f9c951], [`a05d1f625c7a`][a05d1f6] | `recv_bundle` (ADR-0020). Send bundles were costed out in ADR-0020 |
| `IORING_ACCEPT_POLL_FIRST` / `DONTWAIT`; `SOCK_NONEMPTY` on accept | 6.10 | multishot accept loops while the queue is non-empty | [`d3da8e985926`][d3da8e9], [`7dcc758cca43`][7dcc758]; `io_accept` v6.9 vs v6.10 | already in effect on 6.10 and later |
| `IORING_OP_BIND` / `IORING_OP_LISTEN` | 6.11 | bind and listen as SQEs | [`7481fd93fa0a`][7481fd9], [`ff140cc8628a`][ff140cc] | none. Listeners are bound on the main thread for group order (ADR-0016) |
| `IOU_PBUF_RING_INC` (incremental consumption) | 6.12 | a buffer is consumed by bytes; `IORING_CQE_F_BUF_MORE` | [`ae98dbf43d75`][ae98dbf] | candidate experiment, §8 |
| Min-timeout two-stage wait (`IORING_FEAT_MIN_TIMEOUT`) | 6.12 | batching window in `enter` | [`7ed9e09e2d13`][7ed9e09] | **rejected** by ADR-0019 (version confirmed) |
| `IORING_REGISTER_RESIZE_RINGS` | 6.13 | resize SQ/CQ on a live ring | [`79cfe9e59c2a`][79cfe9e] | CQ sizing. zl4 sets CQ = 2 × SQ and has recorded no overflow |
| Registered wait regions (`IORING_REGISTER_MEM_REGION` + `IORING_ENTER_EXT_ARG_REG`) | 6.13 | wait arguments read from a pinned region | [`93238e661855`][93238e6], [`d617b3147d54`][d617b31] | **rejected** by ADR-0021 (version confirmed) |
| NAPI static tracking | 6.13 | the application registers NAPI ids | [`6bf90bd8c58a`][6bf90bd] | `napi_tracking static` |
| Zero-copy receive (`IORING_OP_RECV_ZC`, `IORING_REGISTER_ZCRX_IFQ`) | 6.15 | payload goes into user memory through a page-pool memory provider | [`6f377873cb23`][6f37787], [`11ed914bbf94`][11ed914]; [iou-zcrx.rst v7.0][zcrxdoc] | ADR-0005. Not on virtio-net (below) |
| Vectored registered buffers for SENDMSG_ZC | 6.15 | fixed-buffer `iovec`s | [`23371eac7d9a`][23371ea] | zero-copy (Issue 77 rules apply) |
| `IORING_ENTER_NO_IOWAIT` | 6.15 | the wait is not counted as iowait | [`07754bfd9aee`][07754bf] | accounting only |
| Bundles over INC rings | 6.15; 6.12.81 | | [`cf9536e550dd`][cf9536e]; [ChangeLog-6.12.81][CL6.12.81] | §8 |
| `IORING_SEND_VECTORIZED` | 6.17 | SEND/SEND_ZC take an `iovec` | [`6f02527729bd`][6f02527] | zero-copy (Issue 77 rules) |
| Multishot receive caps (`mshot_len`, `IORING_RECV_MSHOT_LIM`) | 6.17 | per-invocation and total byte caps | [`6a8afb9fff64`][6a8afb9], [`0ebc9a7ecf6a`][0ebc9a7] | fairness. The 6.8 retry cap already covers it |
| `SOCKET_URING_OP_TX_TIMESTAMP` | 6.17 | tx timestamps via `uring_cmd` | [`9e4ed359b8ef`][9e4ed35] | bench instrumentation at most |
| `IORING_REGISTER_QUERY` | 6.18 | extensible feature query | [`c265ae75f900`][c265ae7] | probing |
| `IORING_SETUP_CQE_MIXED` | 6.18 | 16-byte and 32-byte CQEs in one ring | [`e26dca67fde1`][e26dca6] | needed for zcrx, which wants CQE32 or MIXED |
| `IORING_SETUP_SQE_MIXED` | 6.19 | 64-byte and 128-byte SQEs | [`1cba30bf9fdd`][1cba30b] | none |
| `SOCKET_URING_OP_GETSOCKNAME` (with `optlen = 1`, getpeername) | 6.19 | asynchronous getsockname/getpeername | [`5d24321e4c15`][5d24321]; [cmd_net.c v7.0 L136-154][cmdnet7.0] | ADR-0012 (§7) |
| zcrx control/export/sharing (`IORING_REGISTER_ZCRX_CTRL`) | 6.19 | | [m6.19] | zcrx only |
| `IORING_SETUP_SQ_REWIND` | 7.0 | non-circular SQ. Needs `NO_SQARRAY`; not with SQPOLL | [`5247c034a67f`][5247c03]; [m7.0] | ring overhead (ADR-0011) |
| `IORING_REGISTER_BPF_FILTER`, per-task restrictions | 7.0 | classic-BPF filters on SQE contents per opcode | [`d42eb05e60fe`][d42eb05], [`ed82f35b926b`][ed82f35]; [m7.0b] | sandboxing. It bears on io_uring availability in containers, which is the matrix note's subject |
| zcrx large rx buffers (`rx_buf_len`) | 7.0 | "32K buffers can decrease CPU usage by ~30% compared to 4K" | [`795663b4d160`][795663b]; [m7.0z] | zcrx only |

The 6.19 and 7.0 `io_uring/net.c` history beyond the table contains only
fixes and filtering hooks. The fixes are send-bundle-after-poll
(`806ae939c41e`), the `io_bundle_nbufs` OOB (`b948f9d5d305`), rejecting
`SEND_VECTORIZED` where unsupported, and a vectored zero-copy import tied to
its notification. The hook is BPF filtering of `IORING_OP_SOCKET`.
**[src: commit list for `io_uring/net.c` up to v7.0]**

**zcrx and virtio-net.**
- Binding a memory provider to an RX queue fails `-EOPNOTSUPP` without
  `dev->queue_mgmt_ops`. It fails `-EINVAL` unless TCP header/data split is
  enabled ([netdev_rx_queue.c v7.0 L111-131][rxq7.0]).
- `drivers/net/virtio_net.c` has no `queue_mgmt_ops` at [v7.0][vnet7.0] or
  [v7.3][vnet7.3]. v7.3 adds `page_pool` use, but still no queue API.
- `bnxt`, `mlx5`, `gve` and `fbnic` all have it at v7.0.
- The kernel documentation also requires flow steering and RSS. The rental
  fleet's device lacks `VIRTIO_NET_F_RSS` (README "Tuning").
- 7.1 adds a device-less `ZCRX_REG_NODEV` mode, "for testing and
  experimentation where data flows through the copy fallback path" [m7.1].
  That path is not zero-copy.
- **[src + merge]**

## 6. Beyond 7.0

| Release | Items bearing on zl4 | Source |
|---|---|---|
| **7.1** (2026-06-14) | **BPF struct_ops event loop** (§6.1) | [`033af2b3eb19`][033af2b], [`d0e437b76bd3`][d0e437b], [`890819248a86`][8908192], [`98f37634b12b`][98f3763]; [m7.1] |
| | Separate notification `user_data` for zero-copy sends, via `sqe->addr3` ("If zero, it'll inherit sqe->user_data as before"). v7.0's `io_send_zc_prep` rejects a non-zero `addr3` with `-EINVAL`, so detection is clean | [`cb9487333652`][cb94873]; [net.c v7.0 L1340][net7.0-zc] |
| | Vectorised registered-buffer SEND_ZC | [`dce00c83035b`][dce00c8] |
| | `IORING_TIMEOUT_IMMEDIATE_ARG`: the timeout in nanoseconds in `sqe->addr` | [`d8345a21902a`][d8345a2] |
| | `io_uring_buf_reg.min_left` for INC rings. Backported with Cc: stable to 6.12.90, 6.18.30 and 7.0.7 | [`7deba791ad49`][7deba79]; [ChangeLog-6.12.90][CL6.12.90], [ChangeLog-6.18.30][CL6.18.30], [ChangeLog-7.0.7][CL7.0.7] |
| | zcrx `ZCRX_REG_NODEV` | [m7.1] |
| **7.2** (2026-08-17) | Local (`DEFER_TASKRUN`) and normal task_work switched from LIFO llists to a lockless MPSC FIFO queue | [`d46ab2c98aba`][d46ab2c]; [m7.2] |
| | Registered buffers for plain SEND and RECV | [`57ed21fad402`][57ed21f] |
| | BPF ops given an opaque ctx type (an API change for 7.1 programs) | [m7.2] |
| | `access_ok()` on ring-provided buffer addresses | [m7.2] |
| | `IORING_OP_CONNECT` filtering | [m7.2] |
| | zcrx notifications | [m7.2] |
| **7.3** (2026-10-18) | zcrx dynamic areas | [m7.3] |
| | Buffer-select prep uses the generic iov copy helpers | [m7.3] |
| | Eventfd signalling deferred from wakeup handlers | [m7.3] |
| **7.4** (merge window; no rc yet) | Josef Bacik's robustness series (§4) | [m7.4] |
| | io-wq completion rework | [m7.4] |
| | dma-buf registered buffers | [m7.4dma] |
| | RLIMIT_MEMLOCK changes to ring charging (not examined; see the end) | [m7.4] |

The 7.2 task_work rework changes the path every zl4 completion runs through
under `DEFER_TASKRUN` (ADR-0003). zl4 numbers measured on 7.0 should not be
assumed to carry over to 7.2 or later without an A/B. **[inferred]**

### 6.1 The "7.1 BPF event loop"

**What it is.** Pavel Begunkov's "io_uring: introduce callback driven main
loop" ([`033af2b3eb19`][033af2b]) replaces `io_uring_enter()`'s fixed order:
submit, wait, return. Instead it runs a `loop_step` callback, which
"should be able to submit requests, wait for completions, parse them and
repeat", communicating through shared memory. It returns `IOU_LOOP_CONTINUE`
or `IOU_LOOP_STOP`. Follow-ups add three pieces:
- The `io_uring_bpf_ops` struct_ops, with `loop_step`, `ring_fd` and `priv`
  ([`d0e437b76bd3`][d0e437b]).
- The kfuncs `bpf_io_uring_submit_sqes` (sleepable) and
  `bpf_io_uring_get_region` ([`890819248a86`][8908192]).
- Registration ([`98f37634b12b`][98f3763]).

Once a ring has these ops, every `io_uring_enter()` on it runs `io_run_loop()`
instead of the normal path ([io_uring.c v7.1 L2623-2626][iou7.1]).
`io_install_bpf()` refuses SQPOLL or IOPOLL rings, and rings without
`DEFER_TASKRUN` ([bpf-ops.c v7.1 L159-165][bpfops7.1]).

**Release.** v7.1. The commits are in v7.1 and not v7.0 by containment, and
the [for-7.1 pull][m7.1] says "Add a callback driven main loop for io_uring,
and BPF struct_ops on top to allow implementing custom event loop logic".
**[commit + merge + src]**

**Can an ordinary application use it without a custom kernel config? Config:
yes. Privilege: no.**

- **Config.** `config IO_URING_BPF_OPS` is `def_bool y`. It depends on
  `IO_URING` and on `BPF_SYSCALL && BPF_JIT && DEBUG_INFO_BTF`
  ([Kconfig v7.1 L18-21][kcfg7.1]), unchanged at v7.3.
  - Ubuntu 26.10's 7.3.0-10.10 annotations set `CONFIG_IO_URING_BPF_OPS` to
    `y` on amd64 and arm64 ([ub-annot]).
  - Fedora's f44 `kernel-x86_64-fedora.config` sets all three dependencies
    to `y` ([fc-config]). A `def_bool` without a prompt is not listed there,
    so on Fedora "enabled" is **[inferred]** from the dependencies.
  - Ubuntu 26.04's 7.0 does not have the feature at all.
- **Privilege.** Creating a `BPF_MAP_TYPE_STRUCT_OPS` map requires
  `bpf_token_capable(token, CAP_BPF)` ([syscall.c v7.1 L1480-1485][bpfsys7.1-map]).
  Loading a `BPF_PROG_TYPE_STRUCT_OPS` program also requires `CAP_PERFMON`,
  because `is_perfmon_prog_type()` lists it as "has access to struct sock"
  ([L2906-2937][bpfsys7.1-load]). An unprivileged process cannot use it; it
  needs root, file capabilities or a BPF token.
- **API churn.** 7.2 changed the context type that programs receive [m7.2].
- **Toolchain.** zl4 builds BPF without dependencies, as the hand-assembled
  ADR-0014 probe did. To use this it would have to build BTF-described
  struct_ops maps and programs itself. **[inferred]**

**Relevance to zl4.** ADR-0011 already prices the ceiling at about 2% of
zl4's CPU: "the userspace round trip it removes is ~2% of zl4's CPU here,
plus syscall entry/exit; the TCP work it cannot remove is ~95%". ADR-0019
supports that. Cutting enters 19x moved CPU per request by −0.4%. Nothing in
the 7.1 or 7.2 source changes that arithmetic. The loop removes the same
round trip and adds a privilege requirement.

## 7. ADR checks

**ADR-0012: is there a provided-buffer (per-completion) peer address for
multishot accept? No, through v7.3 and current master (`e9954f3fbddd`,
2026-10-31).**
- `IORING_OP_ACCEPT` has no `.buffer_select` in `io_uring/opdef.c`
  ([v7.3 L177][opdef7.3]; the same at master).
- `io_init_req()` fails `IOSQE_BUFFER_SELECT` with `-EOPNOTSUPP` on any opcode
  without it ([io_uring.c v7.3 L1771-1773][iou7.3]).
- `io_accept_prep()` still takes a single `addr`/`addr2` pointer pair
  ([net.c v7.3 L1614][net7.3-acc]).
- `ACCEPT_FLAGS` is only `MULTISHOT | DONTWAIT | POLL_FIRST`
  ([L1611][net7.3-acc]).
- So the race that `src/worker.zig:671-674` avoids by passing `null` still
  exists.

The change that does matter is 6.19's `SOCKET_URING_OP_GETSOCKNAME`. With
`sqe->optlen = 1` it is an asynchronous `getpeername` on the socket the SQE
names ([cmd_net.c v7.0 L136-154][cmdnet7.0]; [`5d24321e4c15`][5d24321]). On
6.19 and later, the `needs_peer` path could fetch the address with one more
SQE instead of a syscall. That works on a direct descriptor too, because
`IORING_OP_URING_CMD` is a file op. **[src; the direct-descriptor part is
inferred from `needs_file`]**

The ADR's recorded saving is about 0.8% of CPU, and this does not change the
decision. It does weaken the second of the two facts the ADR says any revisit
starts from. That fact is that taking the saving "means either giving up
multishot accept or building an accept-time address path that the multishot
race currently forbids". On 6.19 and later there is a third way: keep
multishot accept and fetch the address asynchronously afterwards, per
connection, only where `needs_peer` is set.

**ADR-0022: does fd-table expansion still pay an RCU grace period at 7.0?
Yes.**
- `expand_fdtable()` drops the lock, allocates, and then
  `if (atomic_read(&files->count) > 1) synchronize_rcu();`
  ([fs/file.c v7.0 L252-265][file7.0]).
- The function is byte-identical at v6.17, v7.0, v7.3 and master
  (`e9954f3fbddd`).
- `files->count > 1` is exactly the multi-threaded case the ADR describes.
  **[src]**

## 8. Choosing the recommended kernel

Facts from §1 to §6:

1. **Every zl4 feature** exists on mainline from 6.13, on 6.18.y and on any
   7.x. 6.12.y lacks static NAPI.
2. **Every §4 fix that zl4 exercises** is in 6.18.60 and 7.2.14. 6.18.y lacks
   only `b8c2e9e27636`, which zl4 does not trigger. 6.12.115 has the same
   fixes, but it lacks static NAPI. Three are missing from 7.3.1:
   `6e773b516150`, `8444de681a17` and `9c151648780d`. Upstream 7.0.y, now
   EOL, has none of the October batch. Ubuntu's 7.0.0-42.42 lacks three
   markers: `6e773b516150`, `9c151648780d` and `937d38dcacd6`.
3. **What boots by default where zl4 is measured:**
   - CI: 7.0 (azure).
   - Linode Ubuntu 26.04: 7.0 (generic).
   - Linode Fedora 43/44: 7.2.13.
   - Linode Debian 13: 6.12.113.
   - Trixie-backports: 7.2.11.
   - Linode "Latest 64 bit": 7.2.11, which is before the 7.2.14 batch.
   - None of the environments checked in §1 boots 6.18 by default.
4. **Where existing numbers come from:**
   - The fleet: 6.12.88 and 6.12.113, plus one 7.1.8 kernel A/B.
   - CI: 6.17 through image 20261023, 7.0 from image 20261026.
   - The ADR development environment: "Linux 6.18" (`docs/adr/README.md`,
     "Reading the numbers").
5. **7.2's task_work rework** sits on zl4's hottest kernel path (§6). Numbers
   measured on 7.0 and on 7.2 are not interchangeable until an A/B says they
   are. **[inferred]**

What these favour **[inferred]**:
- If the recommended kernel has to boot unmodified in both CI and the
  rentals, it is **Ubuntu 26.04's 7.0**: azure in CI, generic on Linode. It
  has every feature. The cost is that the October fixes arrive only as
  quickly as Ubuntu SRUs them, which can be checked with the markers in §1.2.
- If the recommended kernel must carry every §4 fix that zl4 exercises, it
  is **6.18.y ≥ 6.18.60** or **7.2.y ≥ 7.2.14**. Either one needs a
  non-default kernel on at least one environment.

For the floor:
- A 7.0 floor is the only candidate that stock hosted runners can CI-test.
- A 6.12 floor keeps the fleet's Debian 13 image. It must name a sublevel (§3.2).
- A 6.18 floor is the oldest with no refused knob.

## 9. Measured-experiment candidates at or below 7.0, by ADR

None of these is proposed work. Each one would need its own issue and
precommitted contract.

- **zcrx (6.15; large rx buffers in 7.0). ADR-0005, ADR-0015.**
  - It is the only ≤7.0 feature that attacks the largest measured bulk cost,
    the copy share of about 37% (ADR-0005, as nuanced on 2026-08-31).
  - It needs a NIC with `queue_mgmt_ops`, header/data split, flow steering
    and RSS, plus CQE32 or `CQE_MIXED` (6.18).
  - None of that exists on the virtio-net fleet (§5), so it is
    hardware-gated. The 2026-09-01 Vultr bare-metal attempt was blocked.
- **Incremental buffer consumption.**
  - Availability: `IOU_PBUF_RING_INC` (6.12); bundles over INC rings (6.15,
    6.12.81); `min_left` (7.1, backported to 6.12.90, 6.18.30 and 7.0.7).
  - **ADR-0004, ADR-0020.** It is aimed at one 32 KiB buffer per small
    message. INC lets many arrivals share one buffer.
  - It breaks zl4's model in which one buffer has one owner. INC is also the
    area with the most 2026 fixes: `3ecd3e03144b`, `418eab7a6f3c`,
    `ed46f39c47eb`, `6028b543884f` and `8444de681a17`.
  - Analyse it on paper before building anything.
- **`IORING_SETUP_NO_SQARRAY` (6.6) and `IORING_SETUP_SQ_REWIND` (7.0).
  ADR-0011.** They save SQ cachelines, which sit inside the ~2% that
  ADR-0011 says is userspace and ring overhead. Like ADR-0021, this is likely
  a paper rejection.
- **`SOCKET_URING_OP_GETSOCKNAME` peer (6.19). ADR-0012.** It replaces one
  synchronous `getpeername` per accepted connection with an SQE, and only on
  `proxy_protocol`/`hash` listeners. Its real significance is that it would
  let direct descriptors (ADR-0012's ~0.8% `fget` saving) coexist with those
  listeners. It is a paper item.
- **Kernel A/B, 7.0 against 7.2 or later. ADR-0003.** This measures a kernel,
  not a feature, and it is the input to §8.
- **Zero-copy send changes** (vectored registered SENDMSG_ZC in 6.15,
  `SEND_VECTORIZED` in 6.17; separate notification `user_data` in 7.1). These
  touch ADR-0006, 0018, 0023, 0024 and 0026. Under AGENTS.md and ADR-0026, any
  such work starts from a new issue with its own contract. None is suggested
  here.
- **Not candidates.**
  - Min-timeout (6.12) and wait regions (6.13): rejected by ADR-0019 and
    ADR-0021. The versions are confirmed above.
  - Send bundles (6.10): costed out in ADR-0020.
  - `IORING_OP_BIND`/`LISTEN` (6.11): would break ADR-0016's bind order.

## Not examined, or could not verify

- **Memlock (out of scope by instruction).** The 7.4 pull and the 2026-10-21
  stable commits carry RLIMIT_MEMLOCK changes for the SQ/CQ rings and for
  provided-buffer rings ("which the region API conversion had started doing").
  I did not examine them. Memlock accounting is frozen under Issue 77.
- **Ubuntu's backport state.** I checked it only by marker grep: `kbuf.c` in
  7.0.0-14.14, 7.0.0-42.42 and azure 7.0.0-1017.17; `napi.c` and `poll.c` in
  7.0.0-42.42. The `937d38dcacd6` marker is a count of `atomic_cmpxchg` in
  `poll.c`: 1 at v7.0 and in Ubuntu 42.42, 2 at master. That is a heuristic,
  not a reading of the patch. Whether, and when, Ubuntu SRUs the October
  batch is unknown.
- **`6e773b516150`'s reachability for zl4.** The io-wq-only path is
  **[inferred]** from the v7.0 source. I did not check it against master's
  code, where the commit was written.
- **The 26.04 HWE plan.** It is unpublished. The 7.3 HWE claim is inferred
  from the Rolling Update Model.
- **Fedora's `CONFIG_IO_URING_BPF_OPS`.** Inferred from its dependencies
  (§6.1).
- **Linode's own kernels.** I did not check their configs for `IO_URING`,
  `NET_RX_BUSY_POLL` or BTF. I also did not check which kernel Linode's
  Ubuntu 24.04 image boots, GA or HWE.
- **The zcrx driver list** came from GitHub code search on master, which
  skips large files. bnxt, mlx5, gve, fbnic and virtio_net were then read
  directly at v7.0. Other drivers were not enumerated.
- **The F45 GA date and GA kernel** were not fetched. Only Bodhi's current
  state is reported.
- **Backport counts in §3.1** count gregkh/linux commits that touch
  `io_uring/` and cite an upstream SHA. Backports that touch only `include/`
  or `net/` are not counted.
- **"master" placements** (`937d38dcacd6`, `67bb1ad9a517`, `6e773b516150`,
  `8444de681a17`, `9c151648780d`) are in Linus's tree after v7.3, at
  `e9954f3fbddd` on 2026-10-31. Until v7.4-rc1 is tagged, "7.4" is an
  expectation.

## Primary links

[rel]: https://www.kernel.org/releases.json
[cdn7]: https://cdn.kernel.org/pub/linux/kernel/v7.x/
[lp-series]: https://api.launchpad.net/devel/ubuntu/series
[lp-resolute]: https://api.launchpad.net/devel/ubuntu/+archive/primary?ws.op=getPublishedSources&source_name=linux&exact_match=true&distro_series=https://api.launchpad.net/devel/ubuntu/resolute
[lp-stonking]: https://api.launchpad.net/devel/ubuntu/+archive/primary?ws.op=getPublishedSources&source_name=linux&exact_match=true&distro_series=https://api.launchpad.net/devel/ubuntu/stonking
[ublc]: https://ubuntu.com/kernel/lifecycle
[ub-kbuf-14]: https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/resolute/tree/io_uring/kbuf.c?h=Ubuntu-7.0.0-14.14#n308
[ub-kbuf-42]: https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/resolute/tree/io_uring/kbuf.c?h=Ubuntu-7.0.0-42.42
[ub-napi-42]: https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/resolute/tree/io_uring/napi.c?h=Ubuntu-7.0.0-42.42#n9
[ub-poll-42]: https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/resolute/tree/io_uring/poll.c?h=Ubuntu-7.0.0-42.42
[az-kbuf]: https://git.launchpad.net/~canonical-kernel/ubuntu/+source/linux-azure/+git/resolute/tree/io_uring/kbuf.c?h=Ubuntu-azure-7.0.0-1017.17
[ub-annot]: https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/stonking/tree/debian.master/config/annotations?h=Ubuntu-7.3.0-10.10
[fc-config]: https://src.fedoraproject.org/rpms/kernel/blob/f44/f/kernel-x86_64-fedora.config
[bodhi-rel]: https://bodhi.fedoraproject.org/releases/?exclude_archived=true
[bodhi-k]: https://bodhi.fedoraproject.org/updates/?packages=kernel&releases=F43&releases=F44&releases=F45
[ri-2404]: https://github.com/actions/runner-images/blob/799bcd0daf03c14c460e2662bcc9ca94a4a8aaa8/images/ubuntu/Ubuntu2404-Readme.md
[ri-2604]: https://github.com/actions/runner-images/blob/b8bdb80eb58efef4ac63bb115c2b65a4e96d50db/images/ubuntu/Ubuntu2604-Readme.md
[ri-2204]: https://github.com/actions/runner-images/blob/69cd9947f67c67e27499cb54d8c7c0d6f6c912c4/images/ubuntu/Ubuntu2204-Readme.md
[ri-14747]: https://github.com/actions/runner-images/issues/14747
[ri-14748]: https://github.com/actions/runner-images/issues/14748
[ri-14254]: https://github.com/actions/runner-images/issues/14254
[li-img]: https://api.linode.com/v4/images
[li-k]: https://api.linode.com/v4/linode/kernels
[li-kdoc]: https://techdocs.akamai.com/cloud-computing/docs/manage-the-kernel-on-a-compute-instance
[madison]: https://api.ftp-master.debian.org/madison?package=linux&s=trixie,trixie-backports&text=on
[madison12]: https://api.ftp-master.debian.org/madison?package=linux&s=bookworm,bookworm-backports&text=on
[u5.19]: https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/include/uapi/linux/io_uring.h?h=v5.19
[u6.0]: https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/include/uapi/linux/io_uring.h?h=v6.0
[u6.1]: https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/include/uapi/linux/io_uring.h?h=v6.1
[u6.2]: https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/include/uapi/linux/io_uring.h?h=v6.2
[u6.8]: https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/include/uapi/linux/io_uring.h?h=v6.8
[u6.9]: https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/include/uapi/linux/io_uring.h?h=v6.9
[u6.10]: https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/include/uapi/linux/io_uring.h?h=v6.10
[u6.13]: https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/include/uapi/linux/io_uring.h?h=v6.13
[st6.1]: https://github.com/gregkh/linux/blob/linux-6.1.y/include/uapi/linux/io_uring.h
[st6.6]: https://github.com/gregkh/linux/blob/linux-6.6.y/include/uapi/linux/io_uring.h
[st6.12]: https://github.com/gregkh/linux/blob/linux-6.12.y/include/uapi/linux/io_uring.h
[st6.18]: https://github.com/gregkh/linux/blob/linux-6.18.y/include/uapi/linux/io_uring.h
[st6.12-kbuf]: https://github.com/gregkh/linux/blob/linux-6.12.y/io_uring/kbuf.c
[sock6.1]: https://github.com/torvalds/linux/blob/v6.1/include/uapi/asm-generic/socket.h#L85
[net6.0]: https://github.com/torvalds/linux/blob/v6.0/io_uring/net.c#L233-L238
[net6.1]: https://github.com/torvalds/linux/blob/v6.1/io_uring/net.c#L238-L246
[net7.0-153]: https://github.com/torvalds/linux/blob/v7.0/io_uring/net.c#L153-L158
[net7.0-812]: https://github.com/torvalds/linux/blob/v7.0/io_uring/net.c#L812
[net7.0-881]: https://github.com/torvalds/linux/blob/v7.0/io_uring/net.c#L881
[net7.0-1113]: https://github.com/torvalds/linux/blob/v7.0/io_uring/net.c#L1113
[net7.0-zc]: https://github.com/torvalds/linux/blob/v7.0/io_uring/net.c#L1340
[net7.3-acc]: https://github.com/torvalds/linux/blob/v7.3/io_uring/net.c#L1611-L1614
[kbuf6.16]: https://github.com/torvalds/linux/blob/v6.16/io_uring/kbuf.c#L277
[kbuf6.17]: https://github.com/torvalds/linux/blob/v6.17/io_uring/kbuf.c#L283
[kbuf6.18]: https://github.com/torvalds/linux/blob/v6.18/io_uring/kbuf.c#L294
[kbuf6.19]: https://github.com/torvalds/linux/blob/v6.19/io_uring/kbuf.c#L294
[kbuf7.0]: https://github.com/torvalds/linux/blob/v7.0/io_uring/kbuf.c#L308
[kbuf7.0-206]: https://github.com/torvalds/linux/blob/v7.0/io_uring/kbuf.c#L206
[kbuf7.1]: https://github.com/torvalds/linux/blob/v7.1/io_uring/kbuf.c#L301-L309
[napi7.0]: https://github.com/torvalds/linux/blob/v7.0/io_uring/napi.c#L9
[jiffies.h L415]: https://github.com/torvalds/linux/blob/v7.0/include/linux/jiffies.h#L415
[cmdnet7.0]: https://github.com/torvalds/linux/blob/v7.0/io_uring/cmd_net.c#L136-L154
[opdef7.3]: https://github.com/torvalds/linux/blob/v7.3/io_uring/opdef.c#L177
[iou7.3]: https://github.com/torvalds/linux/blob/v7.3/io_uring/io_uring.c#L1771-L1773
[iou7.1]: https://github.com/torvalds/linux/blob/v7.1/io_uring/io_uring.c#L2623-L2626
[bpfops7.1]: https://github.com/torvalds/linux/blob/v7.1/io_uring/bpf-ops.c#L159-L165
[kcfg7.1]: https://github.com/torvalds/linux/blob/v7.1/io_uring/Kconfig#L18-L21
[bpfsys7.1-map]: https://github.com/torvalds/linux/blob/v7.1/kernel/bpf/syscall.c#L1480-L1485
[bpfsys7.1-load]: https://github.com/torvalds/linux/blob/v7.1/kernel/bpf/syscall.c#L2906-L2937
[file7.0]: https://github.com/torvalds/linux/blob/v7.0/fs/file.c#L252-L265
[rxq7.0]: https://github.com/torvalds/linux/blob/v7.0/net/core/netdev_rx_queue.c#L111-L131
[vnet7.0]: https://github.com/torvalds/linux/blob/v7.0/drivers/net/virtio_net.c
[vnet7.3]: https://github.com/torvalds/linux/blob/v7.3/drivers/net/virtio_net.c
[zcrxdoc]: https://github.com/torvalds/linux/blob/v7.0/Documentation/networking/iou-zcrx.rst
[m6.18]: https://github.com/torvalds/linux/commit/5832d26433f2bd0d28f8b12526e3c2fdb203507f
[m6.19]: https://github.com/torvalds/linux/commit/0abcfd8983e3d3d27b8f5f7d01fed4354eb422c4
[m7.0]: https://github.com/torvalds/linux/commit/f5d4feed174ce9fb3c42886a3c36038fd5a43e25
[m7.0z]: https://github.com/torvalds/linux/commit/041c16acbafbdd8c089cc077c78e060322dde18c
[m7.0b]: https://github.com/torvalds/linux/commit/591beb0e3a03
[m7.1]: https://github.com/torvalds/linux/commit/23acda7c221a76ff711d65f4ca90029d43b249a0
[m7.2]: https://github.com/torvalds/linux/commit/9b40ba14edcdf70240af8114092a76f75f070774
[m7.3]: https://github.com/torvalds/linux/commit/f5437ff7299e47e76e52d37a2937a4b0f04e399f
[m7.4]: https://github.com/torvalds/linux/commit/fa899d500a0e1eb1ebe25246eaa718f78768c308
[m7.4dma]: https://github.com/torvalds/linux/commit/ed02f4f7ad9b5dabae2118e642cbbafe7dc9bb62
[97bbdc0]: https://github.com/torvalds/linux/commit/97bbdc06a4446bc69d8ba71d722abae542a6b70c
[c0e0d6b]: https://github.com/torvalds/linux/commit/c0e0d6ba25f180ab76d3c18f8b360a119dffa634
[b3fdea6]: https://github.com/torvalds/linux/commit/b3fdea6ecb55c3ceea866ff66486927e51a982b3
[9bb6690]: https://github.com/torvalds/linux/commit/9bb66906f23e50d6db1e11f7498b72dfca1982a2
[06a5464]: https://github.com/torvalds/linux/commit/06a5464be84e4ae48394d34441baf34bf9706827
[493108d]: https://github.com/torvalds/linux/commit/493108d95f1464ccd101d4e5cfa7e93f1fc64d47
[516e82f]: https://github.com/torvalds/linux/commit/516e82f0e043a1a0e8d00800ed0ffe2137cf0e7e
[e307e66]: https://github.com/torvalds/linux/commit/e307e6698165ca6508ed42c69cb1be76c8eb6a3c
[2f9c951]: https://github.com/torvalds/linux/commit/2f9c9515bdfde9e4df1f35782284074d3625ff8a
[a05d1f6]: https://github.com/torvalds/linux/commit/a05d1f625c7aa681d8816bc0f10089289ad07aad
[8d0c12a]: https://github.com/torvalds/linux/commit/8d0c12a80cdeb80d5e0510e96d38fe551ed8e9b5
[ef1186c]: https://github.com/torvalds/linux/commit/ef1186c1a875bfa8a8cbfc2a9670b14b082187a9
[6bf90bd]: https://github.com/torvalds/linux/commit/6bf90bd8c58a305994948eb3409d91a7d8f2edae
[03d89a2]: https://github.com/torvalds/linux/commit/03d89a2de25bbc5c77e61a0cf77663978c4b6ea7
[6e76ac5]: https://github.com/torvalds/linux/commit/6e76ac595855db27bbdaef337173294a6fd6eb2c
[2af89ab]: https://github.com/torvalds/linux/commit/2af89abda7d9c2aeb573677e2c498ddb09f8058a
[8e9fad0]: https://github.com/torvalds/linux/commit/8e9fad0e70b7b62848e0aeb1a873903b9ce4d7c4
[a5d2f99]: https://github.com/torvalds/linux/commit/a5d2f99aff6b6f9cd6a1ab6907d8be8066114791
[4232c6e]: https://github.com/torvalds/linux/commit/4232c6e349f3a591fd0f432e6b858d32095adce6
[d293b1a]: https://github.com/torvalds/linux/commit/d293b1a89694fc4918d9a4330a71ba2458f9d581
[76b367a]: https://github.com/torvalds/linux/commit/76b367a2d83163cf19173d5cb0b562acbabc8eac
[d3da8e9]: https://github.com/torvalds/linux/commit/d3da8e98592693811c14c31f05380f378411fea1
[7dcc758]: https://github.com/torvalds/linux/commit/7dcc758cca432510f77b2fe1077be2314bc3785b
[7481fd9]: https://github.com/torvalds/linux/commit/7481fd93fa0a851740e26026485f56a1305454ce
[ff140cc]: https://github.com/torvalds/linux/commit/ff140cc8628abfb1755691d16cfa8788d8820ef7
[ae98dbf]: https://github.com/torvalds/linux/commit/ae98dbf43d755b4e111fcd086e53939bef3e9a1a
[7ed9e09]: https://github.com/torvalds/linux/commit/7ed9e09e2d13d5d43385153bba4734cb0eafd7fd
[79cfe9e]: https://github.com/torvalds/linux/commit/79cfe9e59c2a12c3b3faeeefe38d23f3d8030972
[93238e6]: https://github.com/torvalds/linux/commit/93238e66185524aad925acefb2312203b9e26d63
[d617b31]: https://github.com/torvalds/linux/commit/d617b3147d54c42351eac63b5398d4ddf4f4011b
[6f37787]: https://github.com/torvalds/linux/commit/6f377873cb23905009759b7366b9fe85c2a6ff37
[11ed914]: https://github.com/torvalds/linux/commit/11ed914bbf948c4a37248f2876973ac18014056d
[23371ea]: https://github.com/torvalds/linux/commit/23371eac7d9a9bca5360cfb3eb3aa08648ee7246
[07754bf]: https://github.com/torvalds/linux/commit/07754bfd9aee59063f8549f6e4d455eae636ecc7
[cf9536e]: https://github.com/torvalds/linux/commit/cf9536e550dd243a1681fdbf804221527da20a80
[6f02527]: https://github.com/torvalds/linux/commit/6f02527729bd31ca4e473bff19fda4ccd5889148
[6a8afb9]: https://github.com/torvalds/linux/commit/6a8afb9fff6478e7944794f089181e93df1c728a
[0ebc9a7]: https://github.com/torvalds/linux/commit/0ebc9a7ecf6acecf8bdf3a3cb02b6073df4a2288
[9e4ed35]: https://github.com/torvalds/linux/commit/9e4ed359b8efad0e8ad4510d8ad22bf0b060526a
[c265ae7]: https://github.com/torvalds/linux/commit/c265ae75f900cea4e415230a77b5d152377627dd
[e26dca6]: https://github.com/torvalds/linux/commit/e26dca67fde194340582cfbb0c0bf661825e9e46
[1cba30b]: https://github.com/torvalds/linux/commit/1cba30bf9fdd6c982708f3587f609a30c370d889
[5d24321]: https://github.com/torvalds/linux/commit/5d24321e4c159088604512d7a5c5cf634d23e01a
[5247c03]: https://github.com/torvalds/linux/commit/5247c034a67f5a93cc1faa15e9867eec5b22f38a
[d42eb05]: https://github.com/torvalds/linux/commit/d42eb05e60fea31de49897d63a1d73f933303bd4
[ed82f35]: https://github.com/torvalds/linux/commit/ed82f35b926b2e505c14b7006473614b8f58b4f4
[795663b]: https://github.com/torvalds/linux/commit/795663b4d160ba652959f1a46381c5e8b1342a53
[033af2b]: https://github.com/torvalds/linux/commit/033af2b3eb19c5ed96825572105bca3611635ada
[d0e437b]: https://github.com/torvalds/linux/commit/d0e437b76bd3c979ddaa6205f5e9ad3e0f95faef
[8908192]: https://github.com/torvalds/linux/commit/890819248a8616558fe12e6c06c918ee1c3a2bc6
[98f3763]: https://github.com/torvalds/linux/commit/98f37634b12b17ad5c56db8fb63cf9d7dc55d74c
[cb94873]: https://github.com/torvalds/linux/commit/cb9487333652b2cfb4f10ef596fc5b675241cae9
[dce00c8]: https://github.com/torvalds/linux/commit/dce00c83035b880deebf7b2f0a204f740cb90d64
[d8345a2]: https://github.com/torvalds/linux/commit/d8345a21902af5d754f2c2aadf877de989e3cac3
[7deba79]: https://github.com/torvalds/linux/commit/7deba791ad495ce1d7921683f4f7d1190fa210d1
[57ed21f]: https://github.com/torvalds/linux/commit/57ed21fad4022d595c6654d3b4d2b2083a79ee25
[d46ab2c]: https://github.com/torvalds/linux/commit/d46ab2c98ababa19b41a5709b6921d7b1add7f74
[d63b0e8]: https://github.com/torvalds/linux/commit/d63b0e8a628e62ca85a0f7915230186bb92f8bb4
[f6a89bf]: https://github.com/torvalds/linux/commit/f6a89bf5278d6e15016a736db67043560d1b50d5
[8c8492c]: https://github.com/torvalds/linux/commit/8c8492ca64e79c6e0f433e8c9d2bcbd039ef83d0
[c7cafd5]: https://github.com/torvalds/linux/commit/c7cafd5b81cc07fb402e3068d134c21e60ea688c
[a68ed2d]: https://github.com/torvalds/linux/commit/a68ed2df72131447d131531a08fe4dfcf4fa4653
[937d38d]: https://github.com/torvalds/linux/commit/937d38dcacd675dc0572d6c9b6743960df3128ed
[67bb1ad]: https://github.com/torvalds/linux/commit/67bb1ad9a517bedf1e1599fe5448620b9f38bf2a
[67c007d]: https://github.com/torvalds/linux/commit/67c007d6c12da3e456c005083696c20d4498ae72
[7c71a0a]: https://github.com/torvalds/linux/commit/7c71a0af81ba72de9b2c501065e4e718aba9a271
[3a08988]: https://github.com/torvalds/linux/commit/3a08988123c868dbfdd054541b1090fb891fa49e
[2c7f023]: https://github.com/torvalds/linux/commit/2c7f023219966777be0687e15b57689894304cd3
[51a4598]: https://github.com/torvalds/linux/commit/51a4598ad5d9eb6be4ec9ba65bbfdf0ac302eb2e
[178b8ff]: https://github.com/torvalds/linux/commit/178b8ff66ff827c41b4fa105e9aabb99a0b5c537
[26ec15e]: https://github.com/torvalds/linux/commit/26ec15e4b0c1d7b25214d9c0be1d50492e2f006c
[b948f9d]: https://github.com/torvalds/linux/commit/b948f9d5d3057b01188e36664e7c7604d1c8ecb5
[70f4886]: https://github.com/torvalds/linux/commit/70f4886bcbb929e88038c8807f1daf7fc587ae7c
[6e773b5]: https://github.com/torvalds/linux/commit/6e773b5161506a4d0e739eb3aa4667d28f20219c
[8444de6]: https://github.com/torvalds/linux/commit/8444de681a179e41a4eb92d5bbe770a0677074a6
[45b3941]: https://github.com/torvalds/linux/commit/45b3941d09d13b3503309be1f023b83deaf69b4d
[2f3cc8e]: https://github.com/torvalds/linux/commit/2f3cc8e441c9f657ff036c56baaab7dddbd0b350
[df8599e]: https://github.com/torvalds/linux/commit/df8599ee18c0e5fe343ffe0b4c379636b8bb839a
[9c15164]: https://github.com/torvalds/linux/commit/9c151648780d89e5446e5f89f3fa2e416c3bb911
[b8c2e9e]: https://github.com/torvalds/linux/commit/b8c2e9e27636b92dc96c12f16894cbc60c58a306
[CL6.1.2]: https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.1.2
[CL6.1.129]: https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.1.129
[CL6.1.135]: https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.1.135
[CL6.1.147]: https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.1.147
[CL6.1.175]: https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.1.175
[CL6.1.191]: https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.1.191
[CL6.6.17]: https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.6.17
[CL6.6.78]: https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.6.78
[CL6.6.88]: https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.6.88
[CL6.6.100]: https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.6.100
[CL6.6.140]: https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.6.140
[CL6.6.161]: https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.6.161
[CL6.12.14]: https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.12.14
[CL6.12.21]: https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.12.21
[CL6.12.24]: https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.12.24
[CL6.12.35]: https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.12.35
[CL6.12.36]: https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.12.36
[CL6.12.40]: https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.12.40
[CL6.12.59]: https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.12.59
[CL6.12.81]: https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.12.81
[CL6.12.86]: https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.12.86
[CL6.12.90]: https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.12.90
[CL6.12.94]: https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.12.94
[CL6.12.114]: https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.12.114
[CL6.12.115]: https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.12.115
[CL6.18.20]: https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.18.20
[CL6.18.22]: https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.18.22
[CL6.18.30]: https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.18.30
[CL6.18.33]: https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.18.33
[CL6.18.36]: https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.18.36
[CL6.18.60]: https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.18.60
[CL7.0.7]: https://cdn.kernel.org/pub/linux/kernel/v7.x/ChangeLog-7.0.7
[CL7.0.10]: https://cdn.kernel.org/pub/linux/kernel/v7.x/ChangeLog-7.0.10
[CL7.0.13]: https://cdn.kernel.org/pub/linux/kernel/v7.x/ChangeLog-7.0.13
[CL7.2.14]: https://cdn.kernel.org/pub/linux/kernel/v7.x/ChangeLog-7.2.14
[CL7.3.1]: https://cdn.kernel.org/pub/linux/kernel/v7.x/ChangeLog-7.3.1
