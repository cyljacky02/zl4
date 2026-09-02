# Vultr bare metal pre-spend fact check: NICs, VPC, billing, credit (2026-09-01)

Primary-source check before renting `vbm-8c-132gb-v2` (Intel E-2388G) and/or
`vbm-24c-256gb-amd` (EPYC 7443P) for real-NIC measurements (RSS with hardware
queues, `ethtool -X` indirection writes, hardware interrupt moderation).
Sources: docs.vultr.com, www.vultr.com, the public (unauthenticated)
`GET https://api.vultr.com/v2/plans-metal` endpoint, and Vultr's official Go
client `vultr/govultr` where the API reference itself was unreachable
(www.vultr.com/api/ serves HTTP 403 to non-browser fetchers; the underlying
OpenAPI spec is not exposed at a guessable URL). Anything Vultr does not
publish is marked UNVERIFIED.

Headlines:

1. **Vultr does not publish NIC vendor or model for bare metal — anywhere.**
   Link speed per plan is published on the product page: the E-2388G plan is
   "10 Gbps Network", the EPYC 7443P plan is "25 Gbps Network". RSS queue
   count, `ethtool -X` support, and interrupt moderation are all UNVERIFIED
   until we run `lspci`/`ethtool` on a box — plan the first hour as hardware
   recon before committing to a measurement design.
2. **VPC on bare metal exists but is "only available for some plans", and the
   plan list is not published.** VPC 2.0 is deprecated (its docs section now
   404s); the original VPC is the current path. The API attaches VPC to bare
   metal only *after* deploy (`POST /v2/bare-metals/{id}/vpcs/attach` plus a
   reboot); the console deploy form has a VPC option. No private-network
   bandwidth or link-topology (VLAN vs. second port) is published.
3. **Hourly billing, one-hour minimum, 672-hour monthly cap — but two
   published hourly rates disagree.** The product page prints monthly/672
   ($0.521/hr for the $350 plans, $1.079/hr for the $725 plan); the API's
   `hourly_cost` field prints monthly/730 ($0.479, $0.993). Budget with the
   higher number. A two-box hour on the E-2388G plan is ≈ $1.04 worst case.
4. **No published deposit or minimum balance for bare metal**, but the ToS
   requires "a valid payment method (like a credit card)" for payable
   services, and every account has a "maximum instance cost" limit. With ~$13
   credit and no recent payments, the two things to check in the console
   before deploy are Account → Limits (does the limit admit a $350–$725/mo
   instance?) and whether a card must be linked — neither is answerable from
   the docs. UNVERIFIED.

## 1. NIC hardware

**Published:** per-plan link speed and specs, nothing else.

- Product page plan rows (https://www.vultr.com/products/bare-metal/):
  - "Intel E-2388G $0.521 per hour · 2 x 1.92 TB NVMe · 8 cores / 16 threads
    @ 3.2 GHz · 128 GB RAM · 10 TB Bandwidth · **10 Gbps Network** · Starting
    from $350 /month"
  - "AMD EPYC 7443P $1.079 per hour · 2 x 480 GB SSD · 2 x 1.92 TB NVMe · 24
    cores / 48 threads @ 2.85 GHz · 256 GB RAM · 10 TB Bandwidth · **25 Gbps
    Network** · Starting from $725 /month"
- Public API (`GET https://api.vultr.com/v2/plans-metal`, no auth) confirms
  the CPU models and adds locations: `vbm-8c-132gb-v2` = E-2388G, 8c/16t,
  131072 MB RAM, `bandwidth: 10240` (GB/mo transfer, not link speed),
  `monthly_cost: 350`, `hourly_cost: 0.479`; `vbm-24c-256gb-amd` = EPYC
  7443P, 24c/48t, 262144 MB RAM, `monthly_cost: 725`, `hourly_cost: 0.993`.
  (The API reports the 7443P's disks as `2 × 480 GB SSD` only; the product
  page adds the `2 × 1.92 TB NVMe` pair.)

**Not published — explicit absence:** NIC vendor/model (Broadcom / Intel /
Mellanox), port count, queue count, driver. Searched docs.vultr.com and
www.vultr.com for NIC/Broadcom/Mellanox/X710/ConnectX/10GbE/25GbE; the bare
metal docs tree (https://docs.vultr.com/bare-metal, .../products/compute/
bare-metal/networking) and the bare-metal datasheet landing page
(https://discover.vultr.com/bare-metal-datasheet) name no hardware. The
bare-metal DHCP troubleshooting guide
(https://docs.vultr.com/troubleshooting-vultr-baremetal-and-dhcp-leases-2023)
mentions no drivers either. **Therefore RSS multi-queue, `ethtool -X`
indirection writes, and hardware interrupt moderation are UNVERIFIED for
these plans** — the 25 Gbps figure on the 7443P plan implies a server-class
25G NIC (every current 25G part does RSS + programmable indirection), but
that is inference, not a Vultr statement. First session on the box:
`lspci -nn | grep -i eth`, `ethtool -i / -l / -x / -c`, before designing
anything.

## 2. VPC / private networking between two bare-metal instances

- **Supported, with an unpublished plan restriction.** Vultr's FAQ, bare
  metal section: "Certain features - including snapshots and custom ISOs -
  are currently not available. **VPCs are only available for some plans.**"
  (https://www.vultr.com/resources/faq/). Which plans is not published
  anywhere we could find — UNVERIFIED for `vbm-8c-132gb-v2` and
  `vbm-24c-256gb-amd` specifically. The deploy form shows it per-plan, so
  this resolves at deploy time without spend.
- **VPC 2.0 is deprecated; use original VPC.** Vultr's official Go client
  annotated the whole VPC2 service "VPC2 is being deprecated" (PR merged
  2025-03-10, https://github.com/vultr/govultr/pull/364) and current
  `govultr` master has removed `vpc2.go`; the docs section
  https://docs.vultr.com/products/network/vpc-2 returns 404. Older
  (now-removed) VPC 2.0 docs stated bare metal support required "two network
  adapters" and that a server could not attach both VPC types — historical
  only, do not design against it.
- **How it attaches.** Console: at deploy the provisioning form offers "VPC
  Network connectivity — connects the instance to a VPC Network in the
  current location"
  (https://docs.vultr.com/products/compute/bare-metal/provisioning); on a
  running server it is Settings → IPv4 → Enable VPC, and "You must restart
  the instance for cloud-init to reconfigure the network interfaces"
  (https://docs.vultr.com/products/compute/bare-metal/networking/vpc).
  API: the bare-metal create body has **no** `attach_vpc` field (unlike VM
  instances, whose create body does) — attachment is post-deploy via
  `POST /v2/bare-metals/{id}/vpcs/attach` with `{"vpc_id": ...}`, detach via
  `.../vpcs/detach`, list via `GET .../vpcs` (official client:
  https://github.com/vultr/govultr/blob/master/bare_metal_server.go,
  `BareMetalCreate` struct and `AttachVPC`). So the flow is: deploy both
  boxes with VPC at the console, or deploy via API then attach + reboot.
- **Same-location requirement:** a VPC is per-location ("connects the
  instance to a VPC Network in the current location"; "You are limited to 5
  VPC networks per Vultr location",
  https://docs.vultr.com/products/network/vpc/faq). Both plans overlap in
  ewr, ams, lhr, cdg, nrt, sgp, sjc, dfw, waw, mad, jnb, blr, del, scl, itm
  (fra only on the two newer lists — check per-plan `locations` in
  `/v2/plans-metal` at deploy time).
- **Not published:** what link the VPC rides on bare metal (shared-NIC VLAN
  vs. second port) and any private-network bandwidth figure. The VPC FAQ has
  no bandwidth spec. UNVERIFIED — measure on the box.

## 3. Billing mechanics

- **Hourly, one-hour minimum, starts at deploy, charges while stopped.**
  "Vultr bills all servers on an hourly basis. ... GPU Instances: Billed up
  to 730 hours per month ... All Other Server Types (including Cloud
  Compute, Optimized Cloud Compute, Bare Metal): Billed up to 672 hours per
  month. The minimum billing unit is one hour, and hourly charges begin when
  a server is deployed, regardless of whether it is powered on or off.
  Servers that are stopped but not destroyed continue to incur hourly
  charges"
  (https://docs.vultr.com/support/platform/billing/how-am-i-billed-for-my-servers).
  The main FAQ confirms both the 672 cap ("Unlike other Vultr Cloud Compute
  plans, which cap charges at 672 hours per month, Vultr VX1 products are
  billed for the actual number of hours in each calendar month") and stopped
  bare metal billing ("Do you charge for stopped bare metal servers? Yes")
  (https://www.vultr.com/resources/faq/).
- **The divisor is inconsistent between Vultr's own sources.** Product page
  hourly = monthly/672 ($350 → $0.521, $725 → $1.079;
  https://www.vultr.com/products/bare-metal/). API `hourly_cost` = 
  monthly/730 ($350 → $0.479, $725 → $0.993; `GET /v2/plans-metal`). Which
  one the invoice uses is UNVERIFIED; budget at the /672 rate. Short-session
  cost at worst case: two E-2388G boxes ≈ $1.04/hr; one 7443P ≈ $1.08/hr;
  our usual ~1 h two-box session fits inside the ~$13 credit either way *if*
  the deploy is allowed at all (see §4).
- **Deploy time.** Current published statement: "Vultr offers on-demand bare
  metal servers, allowing you to deploy instantly. Depending on your
  configuration, some servers may be ready in minutes."
  (https://www.vultr.com/resources/faq/, bare metal section). The
  provisioning guide gives no duration, and we found **no** current "bare
  metal takes longer than VMs" statement on a Vultr property — if that
  sentence existed it has been removed. UNVERIFIED how long the E-2388G /
  7443P plans actually take; billing runs from deploy, so a slow provision
  is billed.

## 4. Payment / credit constraints (~$13 credit, no recent payments)

- **ToS requires a payment method for paid services:** "A valid payment
  method (like a credit card) is required for payable Services."
  (https://www.vultr.com/legal/tos/). Linking a card places "a temporary
  authorization to validate the card", not a charge
  (https://docs.vultr.com/platform/billing/faq).
- **No published bare-metal deposit or minimum balance.** The billing docs
  (how-am-i-billed, make-account-payments, billing FAQ) and the main FAQ say
  nothing about a deposit, prepay floor, or bare-metal-specific gate —
  explicit absence, so whether $13 of credit with no linked card can deploy
  a $350/mo server is UNVERIFIED and only answerable by trying the deploy
  form (it fails before charging if not).
- **Account limits are the published gating mechanism:** "The Vultr account
  limit defines the maximum instances and costs you can have in your
  account. These limits are necessary to control costs or excessive usage" —
  view and request increases at Account → Limits
  (https://docs.vultr.com/platform/billing/manage-account-limits). A
  low-history account's "maximum instance cost" may sit below $350–$725/mo;
  check before planning a session.
- **No auto-payment; manual funding:** "If you prefer manual payment, adding
  additional funds in advance or upon receipt of a funding notice is
  possible. Our system will not initiate an auto-payment."
  (https://www.vultr.com/resources/faq/). You should "fund your Vultr
  account to keep your services running, avoid potential data loss"
  (https://docs.vultr.com/platform/billing/make-account-payments) — no
  published negative-balance policy beyond that; UNVERIFIED what happens at
  $0 mid-rental, so destroy instances before the credit runs dry.
- Promo-code credits require a linked Credit Card or PayPal and expire
  (https://docs.vultr.com/platform/billing/faq).

## What this means for the measurement plan

Deploy nothing yet. The three unknowns that decide feasibility are all
console-visible without spend: (a) does Account → Limits admit a bare-metal
plan, (b) does the deploy form for `vbm-8c-132gb-v2` / `vbm-24c-256gb-amd`
offer VPC in a shared location, (c) does the form accept the order on $13
credit without a card. If all three pass, the first paid hour is hardware
recon (`lspci`, `ethtool -i/-l/-x/-c`) — Vultr publishes no NIC facts, so
RSS/indirection/moderation capability is established on the box, not from
the docs.

## Outcome (2026-09-02): blocked by the account limit, deferred

The deploy was attempted via the API on 2026-09-02 (account funded to
$23.07 credit, payment method present). Results, in order:

- **OS gating is real and per-plan.** `--os 2760` (Ubuntu 26.04 LTS) and
  `--os 2752` (Fedora 44) were both refused for `vbm-8c-132gb-v2` with
  "This OS currently cannot be used with the selected plan". `--os 2625`
  (Debian 13) **passed OS validation** — the error moved on to billing —
  so Debian 13 + trixie-backports (linux 7.1.8, `7.1.8-1~bpo13+1`, per
  packages.debian.org, checked 2026-09-02) was the working kernel plan.
- **The actual gate was §4's account limit:** "You have reached the
  maximum monthly fee limit for this account. To deploy additional
  services, please request a limit increase." The two boxes list at
  $1,075/mo, counted against the limit at monthly price despite hourly
  billing. A limit-increase request was **denied** — Vultr cited the
  absence of a healthy spending history on the account.
- No charge was ever incurred; every create failed validation. The
  session's VPC and SSH key were deleted and the account verified back to
  empty (instances, bare metal, VPCs, reserved IPs, snapshots, SSH keys
  all zero). $23.07 credit remains for a future attempt.

A follow-up probe the same day bounded the limit tighter: **dedicated-CPU
cloud instances are refused too** — `voc-c-32c-64gb-500s-amd` ($640/mo) and
`voc-c-16c-32gb-300s-amd` ($320/mo) both failed with the same
maximum-monthly-fee error on an otherwise empty account, so the limit sits
below $320/mo. The smallest useful rig (load ≥ 16 dedicated vCPU) cannot
exist on this account until it has spending history; nothing was created.

**Decision:** the physical-NIC items are deferred, not abandoned. The
remaining rental-dependent work (A3, the virtio-measurable leftovers of
the 2026-08-31 knobs pass, the kernel 6.12→7.1.8 A/B, and the three-way
comparison) moves back to Linode, whose account has working billing.
Routes back to real hardware, when wanted: build spend history on the
Vultr account first, or the 2026-08-30f handoff's alternative of
Hetzner/OVH hourly bare metal.
