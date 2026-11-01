# Kernel support matrix for the floor decision, from primary sources (2026-11-01)

Input for choosing zl4's kernel floor (oldest kernel it runs on and CI-tests)
and its recommended kernel. Four questions: which upstream longterm lines are
maintained; which server, cloud and container OS kernels are in vendor support
through at least 2027; whether io_uring is reachable by default at all,
independent of kernel version (zl4 has no epoll fallback, `README.md:246-247`);
and how CI can boot several kernels. Deliberately not covered here, because a
parallel note owns them: io_uring/networking feature landing versions 6.0–7.x,
stable backports of specific io_uring fixes, Ubuntu 26.04/26.10, Fedora 43–45,
latest mainline/stable, GitHub-hosted runner kernels and Linode images.

**Decided the same day in ADR-0027** (implementation: #99):

- The floor is 6.12. The recommended kernel is 6.18.y ≥ 6.18.60.
- Startup checks capabilities, not `uname`. RHEL 9's 5.14 version string
  hides io_uring v6.2, so a version check would refuse it.
- io_uring stays the only backend. When io_uring is blocked, zl4 says why
  and how to unblock it.

Every source was read on 2026-11-01; bracketed keys resolve in
[Sources](#sources). Claim tags: **[doc]** = stated in vendor or project
documentation, release notes, lifecycle pages or changelogs; **[pkg]** =
package-archive metadata; **[src]** = read in source code, kernel config or
build manifests at the named branch or tag; **[repo]** = zl4's own records;
**[inferred]** = my deduction, stated by no source. Whatever I could not
confirm is listed under [Open questions](#open-questions) and is absent from
the tables.

Headline findings:

1. **Upstream LTS.** kernel.org maintains six longterm lines: 6.18
   (released 2025-11-30, projected EOL Dec 2028), 6.12 (Dec 2028), 6.6
   (Dec 2027), 6.1 (Dec 2027), 5.15 and 5.10 (both Dec 2026). 6.18 is the 2025
   LTS. **No 2026 LTS is named:** nothing newer than 6.18 is listed as
   longterm, and 7.0.y/7.1.y no longer appear among maintained releases, so a
   7.0 floor would track a distribution kernel (Ubuntu's), not an upstream LTS.
   CIP's SLTS projects 6.1-cip to 2033-08 and 6.12-cip to 2035-06. [doc: K1,
   K2, C1]
2. **Floors, by version number.** 6.1 is met by the default kernel of every OS
   in the matrix except the RHEL 9 family (5.14) and Ubuntu 22.04's GA kernel
   (5.15; its HWE kernel is 6.8). 6.6 also loses Debian 12, SLES 15 SP6/SP7
   (6.4), AL2023 hosts on the 6.1 kernel and Bottlerocket ≤1.32 variants. 6.12
   also loses Ubuntu 22.04 entirely, Ubuntu 24.04's GA kernel (6.8; its
   HWE/cloud kernels are 7.0), COS 121, Flatcar LTS-2024 and Azure Linux 3's
   default kernel (6.6). **6.18 loses every enterprise distribution supported
   past 2030** — RHEL/Alma/Rocky 10, SLES 16.0/16.1, Debian 13 and Oracle UEK 8
   all ship 6.12 — plus COS 125/129 and Flatcar Stable. 7.0 is met only by
   Ubuntu 24.04's HWE/cloud kernels (and 26.04, other note) and Debian
   trixie-backports (7.2.11, no security support). Section 3 has the matrix.
3. **RHEL breaks version arithmetic.** RHEL 9 reports 5.14, but its io_uring
   was rebased to upstream v6.2 for 9.3, and the CentOS Stream 9 and 10 `main`
   uAPI headers declare every symbol zl4 uses, bundles and static NAPI tracking
   included. A `uname`-based floor would reject RHEL 9 whatever it carries.
   [doc: R7; src: R6]
4. **RHEL-family kernels ship io_uring switched off.** RHEL 9.3+ and 10.x
   default `kernel.io_uring_disabled` to 2. io_uring was a Technology Preview
   through 9.7/10.1; the 9.8 and 10.2 release notes list it as supported, yet
   CentOS Stream 9/10 `main` still default to 2. Upstream added the sysctl in
   6.6 with default 0; it does not exist in 6.1.y. Ubuntu, Oracle UEK, COS,
   Bottlerocket, Talos and AL2023's 6.12 kernel leave io_uring on. [doc: R2–R5;
   src: K5, K6, R6, U7, O3, G3, B3, T3, A5]
5. **Every current container default blocks io_uring.** Docker ≥25.0.0,
   containerd ≥2.0.0 and CRI-O/Podman (containers/common, ENOSYS) refuse
   `io_uring_setup`/`enter`/`register`. containerd 1.7 allowed them (EOL
   2026-09-30; Flatcar LTS-2024 still ships it). Kubernetes applies no profile
   unless the pod asks or the kubelet sets `seccompDefault`, but GKE Autopilot
   applies containerd's default to every workload and forbids custom profiles,
   and Talos-generated configs turn `seccompDefault` on. Google's published
   position (2023): io_uring "is disabled on production Google servers".
   [src: M1, M4, M5; doc: M6, G4, G5; src: T3]
6. **Multi-kernel CI is feasible on the runners zl4 already uses.** x64
   GitHub-hosted Linux runners expose KVM (larger runners since 2023-02-23,
   2-vCPU runners since 2024-04-02; a udev rule grants access). virtme-ng is
   maintained (v1.42, 2026-10-13) and boots prebuilt vanilla kernels by version
   from Ubuntu's mainline builds, which carry amd64 packages for 6.1.191,
   6.6.161, 6.12.115 and 6.18.60 (built 2026-10-30) but are labelled
   debug-only. Cilium's little-vm-helper publishes 6.1/6.6/6.12/6.18/7.2 and
   rhel8/rhel9 kernels. [doc: H1, H2, V1, V3; src: V2]

## 1. Upstream longterm lines

| Line | Released | Projected EOL (kernel.org) | Latest, 2026-10-30 | CIP SLTS end (projected) |
|---|---|---|---|---|
| 6.18 | 2025-11-30 | Dec 2028 | 6.18.60 | — |
| 6.12 | 2024-11-17 | Dec 2028 | 6.12.115 | 2035-06-01 |
| 6.6 | 2023-10-29 | Dec 2027 | 6.6.161 | — |
| 6.1 | 2022-12-11 | Dec 2027 | 6.1.191 | 2033-08-01 |
| 5.15 | 2021-10-31 | Dec 2026 | 5.15.224 | — |
| 5.10 | 2020-12-13 | Dec 2026 | 5.10.273 | 2031-01-01 |

All maintained by Greg Kroah-Hartman and Sasha Levin [doc: K1; release
versions: K2]. CIP additionally keeps 4.4-cip (to 2027-01-01) and 4.19-cip (to
2029-01-01); its schedule file notes "All end days are not fixed", and the
6.12-cip announcement says support "was set up to run until mid of 2035"
[doc: C1, C2].

- **Dates are projections.** kernel.org: "The 'projected EOL' dates are not set
  in stone. Each new longterm kernel usually starts with only a 2-year
  projected EOL that can be extended further", and longterm kernels "are picked
  based on various factors" with no announced schedule [doc: K1].
- **No 2026 longterm line.** On 2026-11-01 mainline is 7.3 (2026-10-18) and
  the stable branches are 7.3.1 and 7.2.14 (2026-10-30). `releases.json` lists
  no 7.0.y or 7.1.y branch [src: K2]. **[inferred]** Upstream stable
  maintenance of 7.0 and 7.1 has ended; 7.0 continues as a distribution
  kernel (Ubuntu 26.04 and the 24.04 HWE stack, §2).
- **[inferred]** 6.18 is the only upstream longterm line at or above 6.13, the
  newest version in zl4's list of optional kernel features (static NAPI tracking). The
  landing versions themselves are the parallel note's subject.

## 2. OS kernels in vendor support

Table A. Kernel line(s) a vendor supports on each OS as of 2026-11-01, with
example package versions.

| OS | Kernel line(s) | Vendor support end | Keys |
|---|---|---|---|
| Debian 12 bookworm | 6.1 (`6.1.190-1`); bookworm-backports 6.12 (`6.12.95-1~bpo12+1`) | Full support ended 2026-07-11; LTS to 2028-06-30 (i386, amd64, armhf, arm64, ppc64el) | D1, D3, D5 |
| Debian 13 trixie | 6.12 (`6.12.113-1`); trixie-backports 7.2 (`7.2.11-1~bpo13+1`) | Full to 2028-08-09; LTS to 2030-06-30 | D2, D3, D5 |
| Ubuntu 22.04 | GA 5.15 (`5.15.0-202`); HWE 6.8 (`6.8.0-138~22.04.1`); `linux-image-azure`/`-aws` 6.8 | Standard May 2027 (5.15 and 6.8-HWE kernels: Jun 2027); ESM to 2032 | U1, U2, U4 |
| Ubuntu 24.04 | GA 6.8 (`6.8.0-147`); HWE 7.0 (`7.0.0-42.42~24.04.1`, from 24.04.5); `linux-image-azure`/`-aws`/`-gcp` 7.0 (`7.0.0-1017`, `-1014`, `-1014`) | Standard May 2029 for 6.8 GA and 7.0 HWE; ESM Apr/May 2034 | U1, U2, U4, U5 |
| RHEL 9, Alma 9, Rocky 9 | 5.14.0 (9.8 ships `5.14.0-687.5.3`) with backported io_uring (§4.3) | Full support 2027-05-31; maintenance 2032-05-31 (Alma and Rocky give the same dates) | R1, R3, R8, R10 |
| RHEL 10, Alma 10, Rocky 10 | 6.12.0 (10.2 ships `6.12.0-211.7.3`) | Full support 2030-05-31; maintenance 2035-05-31 (Alma, Rocky same) | R1, R5, R8, R10 |
| Oracle Linux 9/10 | UEK 8 = 6.12 (8U2 `6.12.0-200.74.27`, Mar 2026, for OL9 and OL10); UEK R7 = 5.15 (OL8, OL9); RHCK = the RHEL kernel | Premier support "ten years from the release date of a major Oracle Linux release"; dates per release and per UEK not retrieved | O1, O2, O3 |
| SLES 15 SP6 | 6.4 | General ended 2025-12-31; LTSS to 2028-12-31 | S1, S4 |
| SLES 15 SP7 | 6.4 | General to 2031-07-31; LTSS to 2034-07-31 | S1, S2, S4 |
| SLES 16.0 / 16.1 | 6.12 on both branches | 16.0: general to 2027-11-30, LTS to 2030-11-30. 16.1 (FCS Nov 2026): general to 2028-11-30, LTS to 2031-11-30 | S1, S3, S4 |
| Amazon Linux 2023 | 6.1, 6.12, 6.18 (`6.1.188`, `6.12.110`, `6.18.51` in 2023.12.20260930); `al2023-ami-kernel-default` boots 6.18 since 2026-08-17 | Standard support to 2027-06-30; maintenance to 2029-06-30. Each kernel gets 4 years (2 full, 2 maintenance) | A1–A4 |
| Bottlerocket | aws-k8s-1.31/1.32, aws-ecs-2: 6.1. aws-k8s-1.33–1.35, aws-ecs-3: 6.12. aws-k8s-1.36/1.37: 6.18 | Per variant; a variant pegs its kernel. Kubernetes variants ≤1.30 are unsupported | B1, B2 |
| Google COS LTS | 121: 6.6. 125: 6.12. 129: 6.12. 133: 6.18 | 121: Mar 2027. 125: Feb 2028. 129: Jul 2028. 133: Nov 2028 | G1, G2 |
| Flatcar | Stable 4757.2.3: 6.12.114. LTS-2024 4081.3.12: 6.6.160 (Alpha 4865.0.0: 6.18.58) | Stable is a rolling channel. LTS streams "maintained for an extended lifetime of 18 months"; "yearly LTS streams have an overlap of 6 months" | F1 |
| Talos Linux | 1.12.12: 6.18.49. 1.13.12: 6.18.57. 1.14.5: 6.18.58 | Community support for 1.14 ends at the 1.15.0 release ("2026-12-27, TBD"); enterprise support from Sidero Labs | T1, T2 |
| Azure Linux 3.0 | `kernel` 6.6 (`6.6.157.1`); `kernel-hwe` 6.18 (`6.18.48.1`) | As AKS node OS, through "roughly three years after 1.32 release". Azure Linux 4.0 (6.18) is in preview | Z1–Z3 |

Notes on the table:

- **Debian backports carry no security commitment.** "Is there security support
  for packages from backports.debian.org? Unfortunately not. This is done on a
  best effort basis" [doc: D6]. Commercial ELTS (Freexian) for bookworm runs to
  2033-06-30 [doc: D4].
- **Ubuntu 24.04's HWE moved to the 26.04 kernel in August 2026.** The kernel
  lifecycle page lists "7.0 (HWE) — Ubuntu 24.04.5 LTS (HWE) — Released: Aug
  2026", with standard support to May 2029 [doc: U2]. The 24.04.5 point
  release was announced 2026-09-10 [doc: U5], and its changes include "Add 7.0
  kernel apparmor features for noble" [doc: U6]. Server installs default to the
  GA kernel with HWE optional, and the 24.04 HWE stack follows the rolling
  model [doc: U3]. The cloud kernel flavours in `noble-updates` are already 7.0
  [pkg: U4]. zl4's `ubuntu-24.04` runner booted `7.0.0-1017-azure` on
  2026-10-30 [repo: `bench/EVIDENCE.md:542`], the version that
  `linux-image-azure` (`7.0.0-1017.17~24.04.1`) resolves to [pkg: U4].
- AKS stops supporting Ubuntu 22.04 node pools on 2027-06-30 [doc: Z5].
- **RHEL dates** come from Red Hat's product-life-cycle API (the policy page
  renders its date table client-side) [doc: R1]. Alma and Rocky publish the
  same end dates [doc: R8, R10].
- **SLES 16.1's kernel** is taken from SUSE's `kernel-source` branch `SL-16.1`
  (`SRCVERSION=6.12`) [src: S4]; I did not check whether 16.1 had shipped by
  2026-11-01.
- **AL2023:** the "Important" box in the EC2 guide says new instances from
  `al2023-ami-kernel-default` boot 6.18 from 2026-08-17. Version-specific AMIs
  (`al2023-ami-kernel-6.1`, `-6.12`, `-6.18`) remain [doc: A3]. Per-kernel end
  dates exist only as a chart image [doc: A2].
- **Bottlerocket:** "variants peg to a kernel ... New variants can introduce
  newer LTS kernels"; an existing variant may move kernel only when security
  patches run out [doc: B2]. The kernel per variant comes from each variant's
  `Cargo.toml` [src: B1].
- **Flatcar LTS-2024** (major 4081) started 2025-01-30 and was still releasing
  on 2026-10-29. The LTS feed has no 2025 stream [src: F1].

## 3. Which candidate floors each OS meets

Table B. "yes" means the default kernel meets the floor. Version-number
comparison only; distribution backports (RHEL, SLES, UEK) are not reflected.

| OS | 6.1 | 6.6 | 6.12 | 6.18 | 7.0 |
|---|---|---|---|---|---|
| Debian 12 | yes | bpo¹ | bpo¹ | no | no |
| Debian 13 | yes | yes | yes | bpo¹ | bpo¹ |
| Ubuntu 22.04 | HWE/cloud² | HWE/cloud² | no | no | no |
| Ubuntu 24.04 | yes | yes | HWE/cloud² | HWE/cloud² | HWE/cloud² |
| RHEL/Alma/Rocky 9 | no³ | no³ | no³ | no³ | no³ |
| RHEL/Alma/Rocky 10 | yes | yes | yes | no | no |
| Oracle Linux 9/10 with UEK 8 | yes | yes | yes | no | no |
| SLES 15 SP6/SP7 | yes⁴ | no | no | no | no |
| SLES 16.0/16.1 | yes | yes | yes | no | no |
| Amazon Linux 2023 | yes | yes⁵ | yes⁵ | yes⁵ | no |
| Bottlerocket | yes | ≥1.33, ecs-3 | ≥1.33, ecs-3 | 1.36, 1.37 | no |
| COS LTS | yes | yes | 125, 129, 133 | 133 | no |
| Flatcar Stable | yes | yes | yes | no (Alpha only) | no |
| Flatcar LTS-2024 | yes | yes | no | no | no |
| Talos 1.12–1.14 | yes | yes | yes | yes | no |
| Azure Linux 3.0 | yes | yes | kernel-hwe⁶ | kernel-hwe⁶ | no |

¹ Debian backports kernel; no security support [doc: D6].
² Opt-in HWE kernel on servers; the default `linux-image-azure`/`-aws`/`-gcp`
flavours [pkg: U4].
³ By version number (5.14). The io_uring features are backported (§4.3), so a
feature probe could accept RHEL 9 [inferred].
⁴ 6.4 with SUSE backports.
⁵ With the 6.12 or 6.18 kernel; the 6.18 column needs the 6.18 kernel.
Default-AMI instances launched since 2026-08-17 boot 6.18. The 6.1 kernel and
AMIs are still offered [doc: A3].
⁶ The `kernel-hwe` package on the 3.0 branch [src: Z1]. I did not check
whether AKS node images offer it.

## 4. io_uring availability by default

### 4.1 The sysctl

- `kernel.io_uring_disabled`: `0` lets all processes create instances ("This
  is the default setting"). `1` disables creation for unprivileged processes not
  in `io_uring_group`. `2` disables it for all processes. In both cases
  `io_uring_setup()` fails with `-EPERM`, and existing instances keep working.
  `io_uring_group` defaults to `-1`: with `1`, only `CAP_SYS_ADMIN` may create
  rings [doc: K3].
- It was added by `76d3ccecfa18` ("io_uring: add a sysctl to disable io_uring
  system-wide", Matteo Rizzo, committed 2023-08-21), whose default is a
  zero-initialised `sysctl_io_uring_disabled` [src: K4]. The sysctl is
  documented at `v6.6` and absent at `v6.5`, so **6.6** is the first release
  that has it [src: K5].
- **The sysctl does not exist on 6.1.** `io_uring/io_uring.c` on
  `linux-6.1.y` (6.1.191) has no `sysctl_io_uring_disabled`; `linux-6.6.y` has
  it [src: K6]. AL2023's 6.1 kernel tree lacks it too [src: A5]. On a 6.1
  kernel, io_uring can be withheld only by seccomp or build config [inferred].
- At build time, `IO_URING` is `default y` and only shows a prompt `if EXPERT`
  [src: K7].

### 4.2 Distribution kernel defaults

Table C.

| Kernel | io_uring built | `io_uring_disabled` default | Keys |
|---|---|---|---|
| Ubuntu jammy (5.15), noble (6.8), resolute (7.0) git | yes | 0. jammy's 5.15 carries a backport of the sysctl | U7 [src] |
| RHEL 9.3+, RHEL 10.x, CentOS Stream 9/10, AlmaLinux 10 | yes | **2** | R2, R4, R6, R9 [doc, src] |
| Oracle UEK R7 (`uek7/u3`), UEK 8 (`uek8/u2`), `ueknext/latest` (7.2.12) | yes | 0 | O3 [src] |
| COS R121 (6.6), R125 (6.12), R133 (6.18) | `CONFIG_IO_URING=y` | 0 in the kernel source; no COS release note changing it found | G2, G3 [src] |
| Bottlerocket 6.1 / 6.12 / 6.18 | `CONFIG_IO_URING=y` | Left at the kernel default; `release-sysctl.conf` doesn't set it | B3, B4 [src] |
| Amazon Linux `amazon-6.12.y` / `amazon-6.1.y` | yes | 0 on 6.12; sysctl absent on 6.1 | A5 [src] |
| Talos (siderolabs/pkgs) | `CONFIG_IO_URING=y` | Left at the default; machined's kernel-param defaults don't set it | T3 [src] |
| SUSE SLE15-SP6-LTSS, SLE15-SP7, SL-16.0, SL-16.1 | `CONFIG_IO_URING=y` | not read | S4 [src] |
| Azure Linux 3.0 | `CONFIG_IO_URING=y` | not read | Z1 [src] |
| Flatcar (`main`, 6.18 config) | `CONFIG_EXPERT=y`, `IO_URING` not overridden, so y [inferred] | not read | F2 [src] |
| Debian 12 / 13 | not read | not read. zl4 has run on Debian 13's 6.12.88 and 7.1.8 from trixie-backports | [repo] |

The Debian rows rest on `docs/research/2026-09-04-linode-zero-copy-and-split.md:18`
and `docs/research/2026-09-01-vultr-bare-metal.md:202`. Those runs don't record
the sysctl or the user id.

### 4.3 RHEL 9 and 10

- **RHEL 9.3: Technology Preview, disabled by default.** "By default, this
  feature is disabled. ... `2` io_uring creation is disabled for all processes
  ... This is the default setting. An updated version of the SELinux policy to
  enable the `mmap` system call on anonymous inodes is also required to use
  this feature." [doc: R2]
- **The 9.3 change rebased io_uring.** CentOS Stream 9 MR !2375 (May 2023)
  "updates RHEL's io_uring implementation to match upstream v6.2 + fixes ...
  The final 3 RHEL-only patches disable the feature by default, taint the
  kernel when it is enabled, and turn on the config option." [doc: R7]
- **RHEL 10.0: Technology Preview, disabled by default.** "By default, this
  feature is disabled in RHEL 10". The kernel-parameter chapter lists
  `io_uring_disabled` "`2` (default)" and `io_uring_group` "`-1` (default)"
  [doc: R4]. AlmaLinux's `kernel-6.12.0-31.el10` changelog has "RHEL-only: mark
  io_uring tech preview and disable by default" [src: R9].
- **RHEL 9.8 and 10.2 (May 2026) declare it supported.** Both release notes
  add "`io_uring` interface added for asynchronous I/O", and both revision
  histories (18 Jun 2026) say "Removed Technology Preview for `io_uring` ... as
  it is supported" [doc: R3, R5]. Neither documents a change to the default.
- **The default is still off in CentOS Stream.** `main` of both CentOS Stream
  9 and 10 reads `static int __read_mostly sysctl_io_uring_disabled = 2;`, and
  `io_uring.c` carries no tech-preview marking any more [src: R6].
  **[inferred]** On current RHEL-family kernels io_uring is supported but
  switched off: an administrator must set `kernel.io_uring_disabled=0`, or `1`
  plus `io_uring_group`, before zl4 can start.
- **The backport level is far past 5.14.** CentOS Stream 9 and 10 `main`
  `include/uapi/linux/io_uring.h` declare `IORING_SETUP_SINGLE_ISSUER`,
  `IORING_SETUP_DEFER_TASKRUN`, `IORING_RECV_MULTISHOT`, `IORING_OP_SEND_ZC`,
  `IORING_OP_SENDMSG_ZC`, `IORING_SEND_ZC_REPORT_USAGE`,
  `IORING_REGISTER_PBUF_RING`, `IORING_REGISTER_NAPI`,
  `IORING_RECVSEND_BUNDLE` and `IO_URING_NAPI_TRACKING_STATIC`. They do not
  declare `IORING_REGISTER_ZCRX_IFQ` [src: R6; headers only, behaviour not
  read]. CentOS Stream runs ahead of RHEL GA, so the matching GA minor is not
  established (open question).
- Red Hat's knowledge-base answer "Is io_uring supported in Red Hat
  Enterprise Linux?" (updated 2026-10-08) is subscriber-only [R11].

### 4.4 Container runtime default seccomp profiles

Table D.

| Runtime | `io_uring_setup`/`enter`/`register` | Unlisted syscalls return | First version blocking | Keys |
|---|---|---|---|---|
| Docker Engine (moby) | blocked | `SCMP_ACT_ERRNO`, `defaultErrnoRet: 1` (EPERM) | 25.0.0 (2024-01-19); 24.0.9 allowed them | M1, M2, M3 |
| containerd (CRI default, Kubernetes `RuntimeDefault`) | blocked in 2.0+; allowed in every 1.7.x, 1.7.0 through 1.7.30 and `release/1.7` | `ActErrno`, no errno set in the profile | 2.0.0 (2024-11-05) | M4 |
| CRI-O and Podman (containers/common, now `go.podman.io/common`) | not on the allowlist | `defaultErrnoRet: 38` (ENOSYS) | ENOSYS since containers/common `399bd59e` (2021-06-16). Before that they sat on an explicit EPERM list | M5 |

- **moby.** moby#46762 ("seccomp: block io_uring_* syscalls in default
  profile") merged into milestone 25.0.0. The cherry-pick labels were removed
  ("Removing cherry-pick labels for now"), so 24.x keeps the syscalls
  [doc: M1]. Diffing the profile at the tags confirms it: `v24.0.9` lists all
  three, `v25.0.0` none [src: M1]. Docker's seccomp page lists all three as
  "Blocked due to security vulnerabilities that can be exploited to break out
  of containers" [doc: M3].
- **containerd.** containerd#9320 shipped in milestone 2.0 with label
  `impact/breaking`, and the v2.0.0 release notes include it [doc: M4]. Per
  containerd's `RELEASES.md`, 1.7 reached end of life on 2026-09-30. The
  supported lines all block io_uring: 2.0 (LTS, extended to "March 2027"), 2.2
  (to 2026-11-06) and 2.3 (LTS, to 2028-04-30) [doc, src: M4].
- **Both PRs cite Google's 2023 post** as the reason [doc: M1, M4].
- **CRI-O** `main` imports `go.podman.io/common/pkg/seccomp` and builds on its
  `DefaultProfile()`. Version v0.68.1 resolves to
  `podman-container-tools/container-libs`, `common/v0.68.1`, where the default
  action is `ActErrno` with `ENOSYS` [src: M5].

### 4.5 Kubernetes and managed Kubernetes

- **Kubernetes.** Without the kubelet's `--seccomp-default` (stable since
  v1.27), a pod that requests no profile runs `Unconfined`, and `RuntimeDefault`
  is "defined by the container runtime" [doc: M6]. Pod Security Standards
  *Baseline* forbids an explicit `Unconfined`. *Restricted* requires
  `RuntimeDefault` or `Localhost` [doc: M6]. **[inferred]** In a Restricted
  namespace, zl4 needs a `Localhost` profile that allows the three syscalls.
- **GKE (COS).** "Autopilot (recommended): GKE applies the containerd default
  seccomp profile to all workloads automatically ... Autopilot disallows custom
  seccomp profiles". "Standard: GKE does not apply the containerd default
  seccomp profile to all workloads automatically" [doc: G4]. The COS LTS
  milestones ship containerd 2.0.10 (121), 2.2.7 (125, 129) and 2.3.4 (133)
  [doc: G2]. **[inferred]** zl4 cannot run on GKE Autopilot. On GKE Standard
  it runs unless the pod opts into `RuntimeDefault`.
- **EKS.** The AL2023 EKS AMI release `v20261031` ships containerd
  `2.3.7-1.amzn2023.0.2` for Kubernetes 1.31–1.37. Its kernels are 6.18 for
  1.36–1.37, 6.12 for 1.33–1.35 and 6.1 for 1.31–1.32 [src: A6]. nodeadm's
  kubelet config generator contains no seccomp setting [src: A6, grep of
  `nodeadm/internal/kubelet/config.go`]. Bottlerocket's kubelet template reads
  `seccompDefault: {{default false settings.kubernetes.seccomp-default}}`
  [src: B4]. Its variants from 1.33 on pin containerd 2.2 or 2.3 [src: B1].
- **AKS.** Default seccomp profiles are an opt-in preview: "You need to
  register the `KubeletDefaultSeccompProfilePreview` feature flag". The
  feature's limitations say "AKS only supports the default seccomp profiles
  (`RuntimeDefault` and `Unconfined`)", while the same page separately
  describes custom profiles applied per pod [doc: Z4]. Azure/AKS#4700 announced
  containerd 2.0 as the planned default for Ubuntu 24.04 and Azure Linux 3.0 on
  Kubernetes ≥1.32 [doc: Z6]. I did not check the shipped containerd versions.
- **Talos.** The config generator sets
  `KubeletDefaultRuntimeSeccompProfileEnabled = new(true)`
  (`pkg/machinery/config/generate/kubernetes.go:188`; the legacy path is
  `worker.go:90-91`, for contracts newer than 1.1). The kubelet spec maps that
  flag to `SeccompDefault = true` (`kubelet_spec.go:368-369`) [src: T3]. Talos
  1.12–1.13 ship containerd 2.2.x [doc: T1]. **[inferred]** On a Talos cluster
  built from a generated config, every pod gets `RuntimeDefault` and io_uring
  is blocked.
- **Flatcar LTS-2024** ships containerd 1.7.21 and Docker 26.1.0 [src: F1].
  **[inferred]** On that LTS line, containerd's `RuntimeDefault` still allows
  io_uring, while Docker's default blocks it.

### 4.6 Google's published stance

The 2023-06-16 kCTF post, which its author reposted to oss-security in full
[doc: G5], says "60% of the submissions exploited the io_uring component" and
"io_uring vulnerabilities were used in all the submissions which bypassed our
mitigations". Under "Limiting io_uring" it says: "ChromeOS: We disabled
io_uring"; "GKE AutoPilot: We are investigating disabling io_uring by default";
"It is disabled on production Google servers"; and "we currently consider it
safe only for use by trusted components". The direct blog URL did not extract,
so the repost is the text I read. I found no later Google statement (open
question).

## 5. CI: booting several kernels

### 5.1 KVM on GitHub-hosted runners

- **2023-02-23:** "GitHub-hosted larger Linux runners will be able to make use
  of hardware acceleration", after adding a udev rule that gives the runner
  user `/dev/kvm` (`KERNEL=="kvm", GROUP="kvm", MODE="0666"`) [doc: H1].
- **2024-04-02:** "Actions users of our 2-vCPU GitHub-hosted Linux runners will
  be able to make use of hardware acceleration ... Previously this feature was
  only available on runners with 4 or more vCPUs", with the same udev step
  [doc: H2].
- **Runner sizes.** Since 2024-01-17, public repositories' default Linux labels
  run on 4-vCPU, 16 GiB runners [doc: H3]. The runners reference says
  "GitHub-hosted Linux runners support hardware acceleration for Android SDK
  tools" without naming `/dev/kvm`. It lists x64 and arm64 standard Linux
  runners (4 vCPU public, 2 vCPU private), and `ubuntu-slim` single-CPU runners
  that execute "inside a container rather than a full VM instance" [doc: H4].
- **A working demonstration.** virtme-ng's own CI on `ubuntu-latest` applies
  the udev rule and asserts that the guest's clocksource is `kvm-clock`
  [src: V1].
- zl4's workflows all use `ubuntu-24.04` [repo: `.github/workflows/*.yml`].

### 5.2 Tools that boot an arbitrary kernel

- **virtme-ng** is maintained: v1.42 was released 2026-10-13 and the repo was
  last pushed 2026-10-29. It is "packaged in most major distributions" and on
  PyPI [src, doc: V1]. It boots the host system copy-on-write under a chosen
  kernel ("an exact copy-on-write copy of your live system"), so a
  host-built test binary runs unchanged in the guest [doc: V1]. Relevant
  modes:
  - `vng -r v6.6` "Run[s] a pre-compiled vanilla v6.6 kernel fetched from the
    Ubuntu mainline builds repository";
  - `vng -r ./boot/vmlinuz-…` boots a kernel extracted from distro `.deb`s.
    The README walks through a Debian `6.12.107+deb13` kernel;
  - `vng --build` builds a minimal config. Such kernels "are lacking lots of
    features".

  "You will have a much better experience if KVM is enabled", and the README
  points at the GitHub larger-runner changelog and its manual enable step
  [doc: V1].
- **little-vm-helper (Cilium)** is "used in cilium, tetragon, and pwru" and is
  "not meant ... for running production VMs". `lvh kernels catalog` and
  `lvh kernels pull 6.6-main` fetch prebuilt kernels [doc: V3]. Both repos were
  pushed in late October 2026 [src: GitHub API].
- **vmtest** runs a command in a VM given a kernel (`vmtest -k ./bzImage …`).
  `vmtest-action` wraps it for GitHub Actions [doc: V4]. The last pushes were
  2026-04-22 (vmtest) and 2025-01-10 (action) [src: GitHub API].

### 5.3 Prebuilt kernels per version

| Source | What exists | Caveats | Keys |
|---|---|---|---|
| Ubuntu mainline builds (`kernel.ubuntu.com/mainline`) | amd64 `linux-image-unsigned-*-generic` for v6.1.191, v6.6.161, v6.12.115 and v6.18.60, all built 2026-10-30. 7.0.x–7.3.1 directories also exist | Index marker files `00_For_debugging_purposes_only` and `00_ANY_PRODUCTION_USE_DISCOURAGED_AND_AT_OWN_RISK`. Kernel config not inspected | V2 [src] |
| little-vm-helper images (`quay.io/lvh-images`) | `kernels.json`: bpf-next, bpf, bpf-net, 7.2, 6.18, 6.12, 6.6, 6.1, 5.15, 5.10, 5.4, 4.19 (stable `linux-X.Y.y`), rhel8, rhel9 | BPF-oriented option lists; `IO_URING` not set explicitly | V3 [src] |
| Distribution packages | Exact vendor kernels: Debian (D5), Ubuntu (U4), AL2023, Alma/Rocky RPMs | RHEL-family kernels boot with io_uring disabled (§4.3) | D5, U4 |
| Build from kernel.org | Any tag | Build time on every cache miss; `vng --build` minimal config | V1 |

## What this means for zl4

All of this section is **[inferred]** from the tables above.

1. **What each candidate floor covers.**
   - **6.1**: everything here except RHEL 9 and stock Ubuntu 22.04.
   - **6.6**: also drops Debian 12, SLES 15, AL2023's 6.1 kernel and
     Bottlerocket ≤1.32.
   - **6.12**: keeps every enterprise line with support into 2030+ (RHEL 10
     family, Debian 13, SLES 16.x, UEK 8, AL2023, COS ≥125, Flatcar Stable,
     Talos). It drops Ubuntu 24.04's GA server kernel, though not its
     HWE/cloud kernels.
   - **6.18**: drops RHEL 10, SLES 16, Debian 13 and UEK 8, leaving Ubuntu
     24.04 HWE/cloud, AL2023 6.18, Bottlerocket 1.36+, COS 133 and Talos
     (plus Debian 13 via backports and Azure Linux 3 via `kernel-hwe`).
   - **7.0**: leaves only Ubuntu (plus Debian trixie-backports, which has no
     security support), and 7.0 has no upstream longterm branch behind it.
2. **Version numbers misclassify backported kernels.** RHEL 9 (5.14, io_uring
   at v6.2 or later) and SLES 15 (6.4 with backports) show this. The startup
   check that refuses opt-in features should probe the ring, not `uname`, and
   the same logic argues for the floor check itself.
3. **Two blockers apply at every floor.** The RHEL family needs an operator
   sysctl. Every current container default (Docker ≥25, containerd ≥2, CRI-O,
   Podman, Talos's generated configs, GKE Autopilot) needs an explicit seccomp
   profile allowing `io_uring_setup`, `io_uring_enter` and
   `io_uring_register`. GKE Autopilot cannot be satisfied at all.
   `README.md:246` says "Some container runtimes block `io_uring`"; on current
   versions that is all of them.
4. **Recommended kernel.** 6.18 is the only upstream LTS carrying every listed
   optional kernel feature. The CI runner is already on Ubuntu's 7.0.
5. **CI.** A floor matrix fits on the existing `ubuntu-24.04` runners:
   virtme-ng plus pinned Ubuntu mainline builds (v6.1.191, v6.6.161,
   v6.12.115, v6.18.60). Exact distro kernels (Debian 12/13, AL2023) come from
   their packages. RHEL-family behaviour can be exercised with LVH's `rhel9`
   kernel or an Alma kernel RPM, where the default-off path (`EPERM` from
   `io_uring_setup`) is itself worth a test. NIC-dependent features (NAPI busy
   poll, zero-copy payoff) remain rental-rig work; a QEMU guest only proves
   setup and probing.

## Open questions

1. **RHEL GA kernels.** I did not inspect the shipped RHEL 9.8 / 10.2 (or
   Alma/Rocky) kernel sources. Two things are unknown: whether every
   zl4-required io_uring feature present in CentOS Stream `main` headers is in
   those GA builds, and whether `io_uring_disabled` still defaults to 2 there.
   The release notes are silent on the default; CentOS Stream `main` says 2.
2. **2026 LTS.** Whether a 2026 longterm line will be named, and which one.
   kernel.org lists none and publishes no schedule.
3. **Oracle.** Exact Oracle Linux 9/10 GA and Premier Support end dates; UEK 8
   and UEK R7 end-of-support dates; whether `ueknext` (7.2.12) is a supported
   kernel. The UEK release-mapping page returned 404 to a direct fetch.
   Whether Oracle's RHCK keeps RHEL's default of 2 (not read).
4. **Azure Linux 3.0.** A concrete end date; whether AKS node pools can use
   `kernel-hwe`; the containerd version shipped per AKS node image; which
   Ubuntu kernel flavour AKS nodes boot.
5. **Defaults not read.** `io_uring_disabled` on SUSE (SLES 15 SP6/SP7, 16.x),
   Debian 12/13, Azure Linux 3.0 and Flatcar (whose `CONFIG_IO_URING=y` is
   itself inferred from a config fragment). The runtime value on a booted COS
   node; its kernel default is 0, but userspace sysctl files were not read.
6. **Bottlerocket.** Which containerd aws-k8s-1.31/1.32 and aws-ecs-2 ship;
   their variant manifests pin none.
7. **GKE Autopilot** may accept `seccompProfile: Unconfined`; I found no
   statement either way.
8. **EKS nodeadm.** Whether anything sets `seccompDefault` on EKS AL2023
   nodes; the grep covered one generator file only.
9. **Talos.** Whether existing clusters (configs generated before multidoc)
   all carry `KubeletDefaultRuntimeSeccompProfileEnabled`, and the kernel line
   for Talos 1.15 (alpha).
10. **Google.** Any statement newer than June 2023.
11. **KVM elsewhere on GitHub.** KVM availability on arm64 runners and on
    `ubuntu-slim`. GitHub documents only "hardware acceleration for Android SDK
    tools".
12. **Prebuilt kernel configs.** I did not read the Ubuntu mainline builds' or
    LVH kernels' configs (`CONFIG_IO_URING`, virtio-net, `NET_RX_BUSY_POLL`).
    The mainline builds are labelled debug-only.
13. **Flatcar LTS.** When LTS-2024 ends; the policy states 18 months, the
    stream started 2025-01-30 and was still releasing on 2026-10-29. Whether an
    LTS-2025 stream is planned.
14. **AL2023 kernel dates.** Per-kernel end-of-support dates are published only
    as a chart image.
15. **SLES 16.1** had a planned FCS of Nov 2026; I did not confirm it shipped.

## Sources

All read 2026-11-01. "src" entries were read at the branch or tag named.

- **K1** kernel.org releases page: https://www.kernel.org/category/releases.html
- **K2** https://www.kernel.org/ and https://www.kernel.org/releases.json
- **K3** https://docs.kernel.org/admin-guide/sysctl/kernel.html (`io_uring_disabled`, `io_uring_group`)
- **K4** https://github.com/torvalds/linux/commit/76d3ccecfa186af3120e206d62f03db1a94a535f
- **K5** `Documentation/admin-guide/sysctl/kernel.rst` at https://github.com/torvalds/linux/blob/v6.6/Documentation/admin-guide/sysctl/kernel.rst (present) and `.../blob/v6.5/...` (absent)
- **K6** `io_uring/io_uring.c` at `gregkh/linux` branches `linux-6.1.y` (6.1.191; absent) and `linux-6.6.y` (6.6.161; present): https://raw.githubusercontent.com/gregkh/linux/linux-6.1.y/io_uring/io_uring.c
- **K7** `init/Kconfig` at `gregkh/linux` `linux-6.18.y` (`config IO_URING`)
- **C1** https://gitlab.com/cip-project/cip-lifecycle/-/raw/master/cip-kernel.yml
- **C2** https://cip-project.org/blog/2025/05/26/cip-is-now-supporting-five-slts-kernels
- **D1** https://www.debian.org/releases/bookworm/
- **D2** https://www.debian.org/releases/trixie/
- **D3** https://wiki.debian.org/LTS
- **D4** https://wiki.debian.org/DebianReleases
- **D5** https://packages.debian.org/{bookworm,bookworm-backports,trixie,trixie-backports}/linux-image-amd64
- **D6** https://backports.debian.org/ and https://backports.debian.org/FAQ/
- **U1** https://ubuntu.com/about/release-cycle
- **U2** https://ubuntu.com/about/release-cycle?product=ubuntu-kernel&release=ubuntu+kernel&version=all
- **U3** https://ubuntu.com/kernel/lifecycle
- **U4** https://packages.ubuntu.com/: `noble-updates/{linux-generic,linux-generic-hwe-24.04,linux-image-azure,linux-image-aws,linux-image-gcp}`, `jammy-updates/{linux-image-generic,linux-generic-hwe-22.04,linux-image-azure,linux-image-aws}`
- **U5** https://lists.ubuntu.com/archives/ubuntu-announce/2026-September/000327.html
- **U6** https://documentation.ubuntu.com/release-notes/24.04/5/
- **U7** `io_uring/io_uring.c` in https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/{jammy,noble,resolute} (default branch)
- **R1** https://access.redhat.com/product-life-cycles/api/v1/products?name=Red%20Hat%20Enterprise%20Linux and https://access.redhat.com/support/policy/updates/errata
- **R2** https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/9.3_release_notes/technology-previews
- **R3** https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html-single/9.8_release_notes/index
- **R4** https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html-single/10.0_release_notes/index
- **R5** https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html-single/10.2_release_notes/index
- **R6** CentOS Stream kernel `main`: https://gitlab.com/redhat/centos-stream/src/kernel/centos-stream-9/-/raw/main/io_uring/io_uring.c, `.../centos-stream-10/-/raw/main/io_uring/io_uring.c`, and `include/uapi/linux/io_uring.h` in both
- **R7** https://gitlab.com/redhat/centos-stream/src/kernel/centos-stream-9/-/merge_requests/2375
- **R8** https://wiki.almalinux.org/release-notes/
- **R9** https://git.almalinux.org/rpms/kernel/commit/27979a949cd5087ebd9c0a52e61995e44fed8757
- **R10** https://docs.rockylinux.org/releases/
- **R11** https://access.redhat.com/solutions/4723221 (subscriber-only; not readable)
- **O1** https://docs.oracle.com/en/operating-systems/uek/8/relnotes8.2/UEK-RELNOTES-8-2.pdf
- **O2** https://www.oracle.com/linux/support/
- **O3** `oracle/linux-uek` branches `uek7/u3`, `uek8/u2`, `ueknext/latest` (`Makefile`, `io_uring/io_uring.c`)
- **S1** https://www.suse.com/lifecycle/
- **S2** https://documentation.suse.com/releasenotes/sles/15-SP7/
- **S3** https://documentation.suse.com/releasenotes/sles/16.0/
- **S4** `SUSE/kernel-source` branches `SLE15-SP6-LTSS`, `SLE15-SP7`, `SL-16.0`, `SL-16.1`: `rpm/config.sh` (`SRCVERSION`), `config/x86_64/default`
- **A1** https://docs.aws.amazon.com/linux/al2023/ug/release-cadence.html
- **A2** https://docs.aws.amazon.com/linux/al2023/ug/kernel-lifecycle.html
- **A3** https://docs.aws.amazon.com/linux/al2023/ug/ec2.html
- **A4** https://docs.aws.amazon.com/linux/al2023/release-notes/relnotes-2023.12.20260930.html
- **A5** `amazonlinux/linux` branches `amazon-6.1.y/mainline` (6.1.189) and `amazon-6.12.y/mainline` (6.12.113): `io_uring/io_uring.c`
- **A6** `awslabs/amazon-eks-ami` release `v20261031` (GitHub releases API) and `nodeadm/internal/kubelet/config.go` on `main`
- **B1** `bottlerocket-os/bottlerocket` `develop`: `README.md`, `variants/aws-k8s-1.3{1..7}/Cargo.toml`, `variants/aws-ecs-{2,3}/Cargo.toml`
- **B2** https://github.com/bottlerocket-os/bottlerocket/blob/develop/SECURITY_FEATURES.md ("Update Policy")
- **B3** `bottlerocket-os/bottlerocket-kernel-kit` `develop`: `packages/kernel-{6.1,6.12,6.18}/config-full-bottlerocket-x86_64*`
- **B4** `bottlerocket-os/bottlerocket-core-kit` `develop`: `packages/release/release-sysctl.conf`, `packages/kubernetes-1.37/kubelet-config`
- **G1** https://docs.cloud.google.com/container-optimized-os/docs/release-notes
- **G2** https://docs.cloud.google.com/container-optimized-os/docs/release-notes/m121 (also `m125`, `m129`, `m133`)
- **G3** https://cos.googlesource.com/third_party/kernel at `release-R121-cos-6.6`, `release-R125-cos-6.12`, `release-R133-cos-6.18`: `arch/x86/configs/lakitu_defconfig`, `io_uring/io_uring.c`
- **G4** https://cloud.google.com/kubernetes-engine/docs/concepts/seccomp-in-gke
- **G5** https://seclists.org/oss-sec/2023/q2/235 (author's repost of https://security.googleblog.com/2023/06/learnings-from-kctf-vrps-42-linux.html)
- **F1** https://www.flatcar.org/releases and https://www.flatcar.org/releases-json/releases-{stable,beta,lts}.json
- **F2** `flatcar/scripts` `main`: `sdk_container/src/third_party/coreos-overlay/sys-kernel/coreos-modules/files/{commonconfig-6.18,amd64_defconfig-6.18}`
- **T1** `siderolabs/talos` releases v1.12.12, v1.13.12, v1.14.5 (GitHub releases API)
- **T2** https://docs.siderolabs.com/talos/v1.14/getting-started/support-matrix
- **T3** `siderolabs/talos` `main`: `pkg/machinery/config/generate/{kubernetes.go,worker.go}`, `pkg/machinery/config/contract.go`, `internal/app/machined/pkg/controllers/k8s/kubelet_spec.go`, `internal/app/machined/pkg/controllers/runtime/kernel_param_defaults.go`. Also `siderolabs/pkgs` `main`: `kernel/build/config-amd64`
- **Z1** `microsoft/azurelinux` branch `3.0`: `SPECS/kernel/kernel.spec`, `SPECS/kernel/config`, `SPECS/kernel-hwe/kernel-hwe.spec`
- **Z2** https://learn.microsoft.com/en-us/azure/azure-linux/aks-support-cycle
- **Z3** https://learn.microsoft.com/en-us/azure/azure-linux/release-cadence-lifecycle
- **Z4** https://learn.microsoft.com/en-us/azure/aks/secure-container-access
- **Z5** https://learn.microsoft.com/en-us/azure/aks/node-images
- **Z6** https://github.com/Azure/AKS/issues/4700
- **M1** https://github.com/moby/moby/pull/46762; `profiles/seccomp/default.json` at moby `v24.0.9` and `v25.0.0`; v25.0.0 release date from the GitHub releases API
- **M2** https://github.com/moby/profiles/blob/main/seccomp/default.json
- **M3** https://docs.docker.com/engine/security/seccomp/
- **M4** https://github.com/containerd/containerd/pull/9320; `contrib/seccomp/seccomp_default.go` at `release/1.7`, `v1.7.0`, `v1.7.30`, `v2.0.0`, `release/2.0`, `release/2.1`, `main`; v2.0.0 release notes; `RELEASES.md` on `main`
- **M5** https://github.com/containers/common/commit/399bd59e0d0d3e3845d59a7fe197d08371b061b0; `cri-o/cri-o` `main`: `go.mod`, `internal/config/seccomp/seccomp.go`; `go.podman.io` vanity import and `proxy.golang.org` info for `common` v0.68.1; `podman-container-tools/container-libs` tag `common/v0.68.1`: `common/pkg/seccomp/{default_linux.go,seccomp.json}`
- **M6** https://kubernetes.io/docs/tutorials/security/seccomp/ and https://kubernetes.io/docs/concepts/security/pod-security-standards/
- **H1** https://github.blog/changelog/2023-02-22-hardware-accelerated-android-virtualization-on-actions-windows-and-linux-larger-hosted-runners/
- **H2** https://github.blog/changelog/2024-04-02-github-actions-hardware-accelerated-android-virtualization-now-available/
- **H3** https://github.blog/2024-01-17-github-hosted-runners-double-the-power-for-open-source/
- **H4** https://docs.github.com/en/actions/reference/runners/github-hosted-runners
- **V1** https://github.com/arighi/virtme-ng: `README.md`, `.github/workflows/run.yml`, releases (GitHub API)
- **V2** https://kernel.ubuntu.com/mainline/ and its `v6.1.191/amd64/`, `v6.6.161/amd64/`, `v6.12.115/amd64/`, `v6.18.60/amd64/` listings
- **V3** https://github.com/cilium/little-vm-helper (`README.md`) and `cilium/little-vm-helper-images` `_data/kernels.json`
- **V4** https://github.com/danobi/vmtest (`README.md`)
- **[repo]** `README.md:233-247`; `bench/EVIDENCE.md:542`; `.github/workflows/*.yml`; `docs/research/2026-09-01-vultr-bare-metal.md:202`; `docs/research/2026-09-04-linode-zero-copy-and-split.md:18`
