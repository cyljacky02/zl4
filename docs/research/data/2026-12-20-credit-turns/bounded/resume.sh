#!/bin/bash
# Run from the guest scratch root. The exclusive lock covers this whole batch;
# do not call credit.sh (which takes the same lock) inside it.
set -euo pipefail
[[ $(uname -r) == 6.12.115+deb13.1-cloud-arm64 && $(</proc/sys/kernel/random/boot_id) == 7d8c4f7b-e26b-4c53-a16b-7c985cfe129b ]]
out=ev/matrix-m5.jsonl
completed=$(wc -l < "$out")
[[ $(wc -l < ev/matrix-m5.log) == "$completed" ]]
n=0
while IFS= read -r line; do
  [[ $line == \"*\" ]] || continue
  read -ra c <<< "${line:1:-1}"
  for b in d658727 13c692a 13c692a d658727; do
    ((++n > completed)) || continue
    args=("$b/zig-out/bin/zl4" "${c[@]}" --label m5)
    rc=0
    row=$(sudo -n timeout 90s unshare -n python3 -IuB bench/wire/credit.py "${args[@]}") || rc=$?
    printf '%s\n' "${row:-{\"invalid\":\"no output\",\"rc\":$rc\}}" >> "$out"
    printf 'rc=%s %s\n' "$rc" "${args[*]}" | tee -a ev/matrix-m5.log
  done
done < docs/research/data/2026-12-20-credit-turns/matrix2.sh
[[ $n == 88 && $(wc -l < "$out") == 88 ]]
python3 -IB docs/research/data/2026-12-20-credit-turns/summarize.py "$out" > ev/summary-m5.txt
