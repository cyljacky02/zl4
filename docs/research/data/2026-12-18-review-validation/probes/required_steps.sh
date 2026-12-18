#!/bin/bash
# required_steps.sh <vm> : test.yml's four Required steps, as written there, on that VM's kernel
# (lane adapter replaced by a local exec, as in lane_receipt.sh).
vm=$1
limactl shell "$vm" -- bash -lc '
cd ~/w/fix && export PATH=$HOME/w/zig-aarch64-linux-0.17.0:$PATH LANE_KERNEL=runner
T=/tmp/required; rm -rf $T; mkdir -p $T
echo "# kernel=$(uname -r) arch=$(uname -m)"
for opt in Debug ReleaseFast; do
  for slots in 4 8; do
    printf "pub const experimental_zc_slots: u8 = %s;\npub const evidence_events: u24 = 256;\n" $slots > $T/options-$slots.zig
    .github/lane.sh zig test -O$opt --dep build_options -Mroot=src/main.zig -Mbuild_options=$T/options-$slots.zig --test-filter worker.test. > $T/worker-$slots.log 2>&1
    echo "$opt worker fixtures, $slots slots: $(bash .github/account-lane.sh required $T/worker-$slots.log 2>&1 | tail -1 | sed "s#$T/##")"
    printf "pub const experimental_zc_slots: u8 = %s;\npub const evidence_events: u24 = 0;\npub const zc_slot_used_mask: bool = true;\n" $slots > $T/options-mask-$slots.zig
    .github/lane.sh zig test -O$opt --dep build_options -Mroot=src/main.zig -Mbuild_options=$T/options-mask-$slots.zig --test-filter "slot-use mask" > $T/slot-mask-$slots.log 2>&1
    echo "$opt slot-use mask fixtures, $slots slots: $(bash .github/account-lane.sh required $T/slot-mask-$slots.log --exactly "metrics.test.the slot-use mask costs a normal build nothing and a mask build no cache line" "metrics.test.slot-use mask scrapes the bitwise OR of every worker, never a sum" "worker.test.slot-use mask records each zero-copy slot whose data completion owes a notification" "worker.test.slot-use mask ignores copying sends, errors, empty and notification-free completions, and notifications" 2>&1 | tail -1 | sed "s#$T/##")"
  done
  .github/lane.sh zig test bench/bench.zig -O$opt > $T/benchmark.log 2>&1
  echo "$opt benchmark fixtures: $(bash .github/account-lane.sh required $T/benchmark.log 2>&1 | tail -1 | sed "s#$T/##")"
  .github/lane.sh zig test bench/validation_store.zig -O$opt > $T/attempt-store.log 2>&1
  echo "$opt attempt-store fixtures: $(bash .github/account-lane.sh required $T/attempt-store.log --count validation_store.test. 21 2>&1 | tail -1 | sed "s#$T/##")"
done' 2>&1 | grep -v '^time='
