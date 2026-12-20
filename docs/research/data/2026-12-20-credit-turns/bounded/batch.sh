#!/bin/bash
# Guest scratch root; run once under the exclusive timing lock (do not nest credit.sh).
set -euo pipefail
rev=$1
out=ev/rows-$rev.jsonl
[[ ! -e $out ]]
row() {
    [[ $(uname -r) == 6.12.115+deb13.1-cloud-arm64 && $(</proc/sys/kernel/random/boot_id) == 7d8c4f7b-e26b-4c53-a16b-7c985cfe129b ]]
    local args=("$rev/zig-out/bin/zl4" "$@" --label "$rev") rc=0 result
    result=$(sudo -n timeout 90s unshare -n python3 -IuB bench/wire/credit.py "${args[@]}") || rc=$?
    printf '%s\n' "${result:-{\"invalid\":\"no output\",\"rc\":$rc\}}" >> "$out"
    printf 'rc=%s %s\n' "$rc" "${args[*]}" | tee -a "ev/rows-$rev.log"
}
while IFS= read -r line; do
    [[ $line == \"*\" ]] || continue
    read -ra c <<< "${line:1:-1}"
    row "${c[@]}"
    row "${c[@]}"
done < docs/research/data/2026-12-20-credit-turns/matrix2.sh
for size in small default; do row zero --burst stop --waiters 40 --geometry "$size"; done
[[ $(wc -l < "$out") == 46 ]]
