#!/bin/bash
# Rig fixtures for the Issue 77 NIC payoff contract, section 3 part 4 (#91).
#
# Drives the real bench/threeway-rounds.sh -> threeway.sh -> nic-proxy.sh ops
# path end to end against a mocked proxy host (ssh, scp), mocked generators
# and backends, and mocked host tools (taskset, nstat, sysctl, curl). No host,
# network, root or Linux kernel is needed; it runs wherever bash, GNU awk and
# coreutils do. It covers what the contract requires before any `go`:
# missing and malformed slot-use masks, no added-slot use, bits outside a
# layout, a binary built without the mask, a reboot inside the final round
# (clean, and one that breaks the sitting's last run), a load-host reboot, a
# failed boot read, a missing preconditions boot ID, the clean payoff
# sitting, and issue #65's program unchanged.
# Usage: bash bench/test/payoff-rig.sh
set -u

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
BENCH_DIR=$(cd "$HERE/.." && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

pass=0
fail=0
check() { # NAME CONDITION
  if eval "$2"; then
    pass=$((pass + 1)); echo "PASS  $1"
  else
    fail=$((fail + 1)); echo "FAIL  $1"
  fi
}

EXPECT_LOAD=11111111-2222-4333-8444-555555555555
EXPECT_PROXY=aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee
REBOOTED=99999999-8888-4777-8666-555555555555

# --- unit: the pure checks in lib.sh -----------------------------------------
source "$BENCH_DIR/lib.sh"
mask() { slot_mask_check "$1" "$2" > "$WORK/mask.out"; }
check "eight-slot row: full mask is valid"           'mask zl4zcs8 0xff && [ "$(cat "$WORK/mask.out")" = 0xff ]'
check "eight-slot row: base slots only is valid"     'mask zl4zc32s8 0x0f'
check "four-slot row: its own slots are valid"       'mask zl4zc 0x0f'
check "four-slot row: bit 4 is outside the layout"   '! mask zl4zc 0x1f && grep -q "outside the zl4zc layout" "$WORK/mask.out"'
check "zero-copy-off row: zero is valid"             'mask zl4 0x00 && mask zl4last 0x00 && mask zl4b 0x00'
check "zero-copy-off row: any bit is invalid"        '! mask zl4 0x01 && ! mask zl4last 0x80 && ! mask zl4b 0x02'
check "missing mask is invalid, not zero"            '! mask zl4zcs8 "" && grep -q missing "$WORK/mask.out" && ! mask zl4zcs8 missing'
check "malformed masks are invalid"                  '! mask zl4zcs8 0xfff && ! mask zl4zcs8 255 && ! mask zl4zcs8 0xFF && ! mask zl4zcs8 0x1 && ! mask zl4zcs8 malformed'
check "an unknown mode has no layout"                '! mask nginx 0x00'
check "added slots: 0x10 and 0x80 count, 0x0f does not" 'slot_mask_high 0x10 && slot_mask_high 0x80 && ! slot_mask_high 0x0f && ! slot_mask_high 0x00'
check "boot check: matching IDs pass"                'boot_check $EXPECT_LOAD $EXPECT_PROXY $EXPECT_LOAD $EXPECT_PROXY'
check "boot check: a missing read fails"             '! boot_check $EXPECT_LOAD $EXPECT_PROXY "" $EXPECT_PROXY && [[ "$BOOT_REASON" == *"missing or malformed"* ]]'
check "boot check: a malformed read fails"           '! boot_check $EXPECT_LOAD $EXPECT_PROXY $EXPECT_LOAD not-a-uuid'
check "boot check: a changed load ID fails"          '! boot_check $EXPECT_LOAD $EXPECT_PROXY $REBOOTED $EXPECT_PROXY && [[ "$BOOT_REASON" == "load boot ID changed"* ]]'
check "boot check: a changed proxy ID fails"         '! boot_check $EXPECT_LOAD $EXPECT_PROXY $EXPECT_LOAD $REBOOTED && [[ "$BOOT_REASON" == "proxy boot ID changed"* ]]'

# --- the mocked hosts ----------------------------------------------------------
MOCK=$WORK/mock
mkdir -p "$MOCK/bin"

# The proxy host. The last argument is the remote command. State lives in
# $MOCK_STATE: `starts` is the row ordinal (one proxy start per measured
# run), `current` the started config and binary, `phase` started/stopped,
# `proxy-boot` the proxy's boot ID. `plan` lines are `<kind> <row> <value>`:
#   mask <row> <metric value|ABSENT>  the slot-use mask that row's scrape shows
#   reboot_at_stop <row> <uuid>       the proxy reboots during that row
#   reboot_fail_at_report <row> <uuid> it reboots mid-run: that row's report
#                                     ssh fails and the proxy comes back new
#   load_reboot_at_stop <row> <uuid>  the load host reboots during that row
#   fail_after <row> 1                that row's after-run boot read fails once
#   nomask_build all 1                the deployed binaries lack the mask
cat > "$MOCK/bin/ssh" <<'EOF'
#!/bin/bash
S=$MOCK_STATE
cmd=${!#}
plan() { awk -v k="$1" -v n="$2" '$1 == k && $2 == n { print $3; exit }' "$S/plan" 2>/dev/null; }
row=$(cat "$S/starts" 2>/dev/null || echo 0)
case "$cmd" in
  *"nic-proxy.sh iface"*) echo eth1 ;;
  *"nic-proxy.sh info"*) echo "kernel: mock"; echo "  scatter-gather: on" ;;
  "nginx -v"*) echo "nginx version: mock"; echo "HAProxy version mock" ;;
  "sha256sum "*)
    set -- $cmd
    echo "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  $2"
    echo "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb  $3" ;;
  "cat /proc/sys/kernel/random/boot_id")
    if [ "$(cat "$S/phase" 2>/dev/null)" = stopped ] && [ "$(plan fail_after "$row")" = 1 ] && [ ! -e "$S/failed-$row" ]; then
      touch "$S/failed-$row"; exit 255
    fi
    cat "$S/proxy-boot" ;;
  *"nic-proxy.sh start tw "*)
    echo $(( row + 1 )) > "$S/starts"
    set -- $cmd
    echo "$5 ${7:-default}" > "$S/current"
    echo started > "$S/phase" ;;
  "grep -q "*)
    line=${cmd#grep -q \'}; line=${line%%\'*}
    read -r conf bin < "$S/current"
    case "$line" in
      *"4 notification slots"*) [[ "$bin" == *-s4 ]] ;;
      *"8 notification slots"*) [[ "$bin" == *-s8 ]] ;;
      *"coalesced sends of 65536+"*) [[ "$conf" == */threeway-zl4zc.conf ]] ;;
      *"coalesced sends of 32768+"*) [[ "$conf" == */threeway-zl4zc32.conf ]] ;;
      *"slot-use mask exported"*) [ "$(plan nomask_build all)" != 1 ] ;;
      *) true ;;
    esac ;;
  *"nic-proxy.sh stop tw"*)
    if [ "$(cat "$S/phase" 2>/dev/null)" = started ]; then
      echo stopped > "$S/phase"
      r=$(plan reboot_at_stop "$row")
      [ -n "$r" ] && echo "$r" > "$S/proxy-boot"
      r=$(plan load_reboot_at_stop "$row")
      [ -n "$r" ] && echo "$r" > "$S/load-boot"
    fi ;;
  *"nic-proxy.sh ops "*)
    read -r conf bin < "$S/current"
    case "$conf" in
      */threeway-zl4.conf|*/threeway-zl4b.conf) sends=0; noslot=0; mask=0 ;;
      *) if [[ "$bin" == *-s8 ]]; then sends=1000; noslot=40; mask=255; else sends=1000; noslot=400; mask=15; fi ;;
    esac
    m=$(plan mask "$row"); [ -n "$m" ] && mask=$m
    {
      for k in cqes recv_bundles recv_bundle_bufs bundle_desync stale_gen stale_free bufs_held buf_exhausted cq_overflow sq_full napi_ids_tracked zc_copied zc_unreported zc_enomem zc_partial zc_held_up zc_held_down; do
        echo "zl4_$k 0"
      done
      echo "zl4_backpressure 40000"
      echo "zl4_zerocopy_sends $sends"
      echo "zl4_zc_no_slot $noslot"
      echo "zl4_zc_bytes $(( sends * 300000 ))"
      echo "zl4_bytes_up 1000000000"
      echo "zl4_bytes_down 1000000000"
      for p in zerocopy no_slot; do
        c=$sends; [ "$p" = no_slot ] && c=$noslot
        for le in 16384 32768 65536 131072 262144 524288 1048576 +Inf; do
          echo "zl4_zc_send_size_bytes_bucket{path=\"$p\",le=\"$le\"} $c"
        done
        echo "zl4_zc_send_size_bytes_sum{path=\"$p\"} 0"
        echo "zl4_zc_send_size_bytes_count{path=\"$p\"} $c"
      done
      [ "$mask" = ABSENT ] || echo "zl4_zc_slot_used_mask $mask"
    } > "$S/metrics.txt"
    CURL_BODY="$S/metrics.txt" bash "$MOCK_BENCH_DIR/nic-proxy.sh" ops 9700 ;;
  *"nic-proxy.sh report "*)
    r=$(plan reboot_fail_at_report "$row")
    if [ -n "$r" ]; then echo "$r" > "$S/proxy-boot"; exit 255; fi
    echo "PROXYCPU 800 8000 12 60" ;;
  *"nic-proxy.sh tcpdelta"*) echo "RetransSegs=0" ;;
  *) : ;;
esac
EOF
printf '#!/bin/bash\nexit 0\n' > "$MOCK/bin/scp"
printf '#!/bin/bash\nshift 2\nexec "$@"\n' > "$MOCK/bin/taskset"
printf '#!/bin/bash\necho "TcpRetransSegs 0 0.0"\n' > "$MOCK/bin/nstat"
printf '#!/bin/bash\nexit 0\n' > "$MOCK/bin/sysctl"
printf '#!/bin/bash\ncat "$CURL_BODY"\n' > "$MOCK/bin/curl"
cat > "$MOCK/bench" <<'EOF'
#!/bin/bash
case "$1" in
  server) exec sleep 600 ;;
  bulk) echo "bulk conns=$3 bytes=$4: 55 MB/s relayed in 1.00s  errors=0" ;;
  *) exit 0 ;;
esac
EOF
chmod +x "$MOCK/bin/"* "$MOCK/bench"

# sitting NAME [PLAN-LINE]... — one bulk payoff sitting, three rounds, in its
# own state directory; extra environment comes from the caller. Row ordinals
# with CONTENDERS="zl4zc zl4zcs8 zl4zc32s8" BRACKET=zl4:
#   round 1:  1 zl4   2 zl4zc      3 zl4zcs8    4 zl4zc32s8  5 zl4last
#   round 2:  6 zl4   7 zl4zcs8    8 zl4zc32s8  9 zl4zc     10 zl4last
#   round 3: 11 zl4  12 zl4zc32s8 13 zl4zc     14 zl4zcs8   15 zl4last
sitting() {
  local name=$1
  shift
  S=$WORK/$name
  mkdir -p "$S"
  printf '%s\n' "$@" > "$S/plan"
  echo "$EXPECT_PROXY" > "$S/proxy-boot"
  echo "$EXPECT_LOAD" > "$S/load-boot"
  (
    export PATH="$MOCK/bin:$PATH" MOCK_STATE="$S" MOCK_BENCH_DIR="$BENCH_DIR"
    export PROXY=10.0.0.1 SELF=127.0.0.1 BENCH="$MOCK/bench" BOOT_ID_FILE="$S/load-boot"
    export SOURCE_REV=0000000000000000000000000000000000000000
    export ZL4_S4=/root/zl4-bench/zl4-s4 ZL4_S8=/root/zl4-bench/zl4-s8
    export BOOT_LOAD=${SIT_BOOT_LOAD-$EXPECT_LOAD} BOOT_PROXY=${SIT_BOOT_PROXY-$EXPECT_PROXY}
    export WORKLOAD=bulk BRACKET=zl4 ROUNDS=3 REPEATS=1 CONNS=4 BULK_MB=1 SECS=1 SS_SAMPLES=0
    export BACKENDS=2 LOADGENS=2 FULL="$S/full.log"
    export CONTENDERS=${SIT_CONTENDERS-"zl4zc zl4zcs8 zl4zc32s8"}
    export PAIRS=${SIT_PAIRS-"zl4zc:zl4zcs8 zl4zc:zl4zc32s8"}
    bash "$BENCH_DIR/threeway-rounds.sh" 8 > "$S/out.log" 2> "$S/err.log"
    echo $? > "$S/rc"
  )
}
rc() { cat "$WORK/$1/rc"; }
both() { cat "$WORK/$1/out.log" "$WORK/$1/err.log" "$WORK/$1/full.log" 2>/dev/null; }
# round_section NAME R — that round's filtered lines.
round_section() { awk -v r="$2" '/^--- round / { split($3, a, "/"); on = (a[1] == r) } on' "$WORK/$1/out.log"; }
count() { both "$1" | grep -c -- "$2"; }

echo "--- end to end: the clean payoff sitting"
sitting clean
check "clean: exit 0"                                   '[ "$(rc clean)" = 0 ]'
check "clean: every run read both hosts before and after" '[ "$(grep -c "^    boot before load=$EXPECT_LOAD proxy=$EXPECT_PROXY" "$WORK/clean/full.log")" = 15 ] && [ "$(grep -c "^    boot after load=$EXPECT_LOAD proxy=$EXPECT_PROXY" "$WORK/clean/full.log")" = 15 ]'
check "clean: every zl4 row carries its mask"           '[ "$(grep -c "^RESULTMASK " "$WORK/clean/out.log")" = 15 ]'
check "clean: masks match each layout"                  'grep -q "^RESULTMASK zl4zcs8 0xff" "$WORK/clean/out.log" && grep -q "^RESULTMASK zl4zc 0x0f" "$WORK/clean/out.log" && grep -q "^RESULTMASK zl4 0x00" "$WORK/clean/out.log"'
check "clean: both pairs matched in all three rounds"   '[ "$(grep -c "matched pair" "$WORK/clean/out.log")" = 6 ]'
check "clean: no finding"                               '! both clean | grep -q FINDING'

echo "--- end to end: an eight-slot row with no added-slot use"
sitting nohigh "mask 7 15"
check "no added slot: the row stands (exit 0)"          '[ "$(rc nohigh)" = 0 ] && round_section nohigh 2 | grep -q "^RESULTMASK zl4zcs8 0x0f"'
check "no added slot: the row says it leaves the candidate unarmed" 'grep -q "zl4zcs8: slot mask 0x0f shows no added-slot use" "$WORK/nohigh/full.log"'
check "no added slot: not dropped as invalid"           '! both nohigh | grep -q FINDING'

echo "--- end to end: a no-added-slot row that is then dropped"
sitting nohighdropped "mask 7 15" "fail_after 7 1"
check "dropped row: its after-read failure drops it"   'grep -q "zl4zcs8 rep 1 failed its boot identity check after running" "$WORK/nohighdropped/full.log"'
check "dropped row: no E4 note for a row that fell"    '! grep -q "shows no added-slot use" "$WORK/nohighdropped/full.log" && ! grep -q "shows no added-slot use" "$WORK/nohighdropped/out.log"'

echo "--- end to end: missing, malformed and out-of-layout masks"
sitting masks "mask 3 ABSENT" "mask 8 300" "mask 13 31" "mask 11 1"
check "masks: a missing mask drops the row"             'grep -q "FINDING zl4zcs8: zc_slot_used_mask missing" "$WORK/masks/full.log"'
check "masks: a malformed mask drops the row"           'grep -q "FINDING zl4zc32s8: zc_slot_used_mask malformed (malformed)" "$WORK/masks/full.log"'
check "masks: a four-slot bit 4 drops the row"          'grep -q "FINDING zl4zc: zc_slot_used_mask 0x1f sets a bit outside the zl4zc layout" "$WORK/masks/full.log"'
check "masks: a non-zero zero-copy-off row drops"       'grep -q "FINDING zl4: zc_slot_used_mask 0x01 sets a bit outside the zl4 layout" "$WORK/masks/full.log"'
check "masks: dropped rows enter no aggregate (exit 1)" '[ "$(rc masks)" = 1 ] && ! round_section masks 1 | grep -q "^RESULTMASK zl4zcs8"'
check "masks: a dropped bracket discards round 3"       'round_section masks 3 | grep -q "opening/closing bracket missing"'

echo "--- end to end: a reboot inside the final round"
sitting reboot "reboot_at_stop 12 $REBOOTED"
check "reboot: the spanning row fails its after-run read" 'grep -q "FINDING zl4zc32s8: boot identity after the run: proxy boot ID changed from $EXPECT_PROXY to $REBOOTED" "$WORK/reboot/full.log"'
check "reboot: every later row fails before it runs"    'for m in zl4zc zl4zcs8 zl4last; do grep -q "FINDING $m: boot identity before the run: proxy boot ID changed" "$WORK/reboot/full.log" || exit 1; done'
check "reboot: no rebaseline (4 findings, 12 starts)"   '[ "$(grep -c "FINDING.*proxy boot ID changed" "$WORK/reboot/full.log")" = 4 ] && [ "$(cat "$WORK/reboot/starts")" = 12 ]'
check "reboot: rounds 1-2 keep their rows"              '[ "$(round_section reboot 1 | grep -c "^RESULTEFF ")" = 5 ] && [ "$(round_section reboot 2 | grep -c "^RESULTEFF ")" = 5 ]'
check "reboot: aggregate withheld (exit 1)"             '[ "$(rc reboot)" = 1 ] && grep -q "slot aggregate withheld" "$WORK/reboot/err.log"'

echo "--- end to end: a reboot that breaks the sitting's last run"
sitting brokenrun "reboot_fail_at_report 15 $REBOOTED"
check "broken run: the run fails mid-way"                'grep -q "zl4last rep 1 did not run to completion" "$WORK/brokenrun/full.log"'
check "broken run: its after-read still records the reboot" 'grep -q "^    boot after load=$EXPECT_LOAD proxy=$REBOOTED" "$WORK/brokenrun/full.log" && grep -q "FINDING zl4last: boot identity after the run: proxy boot ID changed" "$WORK/brokenrun/full.log"'
check "broken run: every run read both hosts after"     '[ "$(grep -c "^    boot after " "$WORK/brokenrun/full.log")" = 15 ]'

echo "--- end to end: a load-host reboot"
sitting loadreboot "load_reboot_at_stop 5 $REBOOTED"
check "load reboot: the spanning row fails after"       'grep -q "FINDING zl4last: boot identity after the run: load boot ID changed from $EXPECT_LOAD to $REBOOTED" "$WORK/loadreboot/full.log" && grep -q "zl4last rep 1 failed its boot identity check after running" "$WORK/loadreboot/full.log"'
check "load reboot: the next row fails before it runs"  'grep -q "FINDING zl4: boot identity before the run: load boot ID changed" "$WORK/loadreboot/full.log" && grep -q "zl4 rep 1 failed its boot identity check before running" "$WORK/loadreboot/full.log" && [ "$(cat "$WORK/loadreboot/starts")" = 5 ]'

echo "--- end to end: binaries built without the mask"
sitting nomask "nomask_build all 1"
check "no mask build: every zl4 row fails at startup"   '[ "$(grep -c "did not report .zero-copy transmit: slot-use mask exported" "$WORK/nomask/full.log")" = 15 ] && ! grep -q "^RESULTMASK" "$WORK/nomask/out.log"'
check "no mask build: nothing is measured (exit 1)"     '[ "$(rc nomask)" = 1 ] && ! grep -q "^      gen " "$WORK/nomask/full.log"'

echo "--- end to end: one failed boot read"
sitting readfail "fail_after 4 1"
check "read failure: drops that row"                    'grep -q "FINDING zl4zc32s8: boot identity after the run: proxy boot ID .* is missing or malformed" "$WORK/readfail/full.log"'
check "read failure: the next row still runs"           'round_section readfail 1 | grep -q "^RESULTEFF zl4last " && [ "$(grep -c FINDING "$WORK/readfail/full.log")" = 1 ]'

echo "--- end to end: preconditions boot IDs are required"
SIT_BOOT_PROXY= sitting noboot
check "no BOOT_PROXY: refused before any host operation" '[ "$(rc noboot)" = 1 ] && grep -q "set BOOT_PROXY" "$WORK/noboot/full.log" && [ ! -e "$WORK/noboot/starts" ]'

echo "--- end to end: issue #65's program is untouched"
SIT_CONTENDERS="zl4zc zl4zc32 zl4zc32s8" SIT_PAIRS="" SIT_BOOT_LOAD= SIT_BOOT_PROXY= sitting issue65
check "issue 65: runs without boot IDs (exit 0)"        '[ "$(rc issue65)" = 0 ]'
check "issue 65: no payoff boot reads or masks"         '! grep -q "^    boot before" "$WORK/issue65/full.log" && ! grep -q "^RESULTMASK" "$WORK/issue65/out.log"'
check "issue 65: its default pair still gates"          '[ "$(grep -c "matched pair zl4zc32:zl4zc32s8" "$WORK/issue65/out.log")" = 3 ]'

echo "pass=$pass fail=$fail"
[ "$fail" = 0 ]
