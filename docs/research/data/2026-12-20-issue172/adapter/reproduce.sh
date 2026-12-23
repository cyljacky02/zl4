#!/usr/bin/env bash
# Rebuild the source trees of the two Process / Wire subjects of #172 from
# commits on this branch plus the portable diffs here, without the local-only
# commits they were cut from (4ca9552 = held #162 candidate, f091af3 = local
# adapter; neither is on any remote, neither is merged).
#
#   reproduce.sh OUTDIR        (run from any directory of a zl4 clone that
#                               contains 3b9f78d and 9c171d1; OUTDIR must lie
#                               outside that clone)
#
# Leaves OUTDIR/baseline-4ca9552 and OUTDIR/adapter-f091af3, each holding
# src/, build.zig, build.zig.zon and zl4.conf.example, and checks every file
# against the blob ids recorded from the original commits (*.tree.txt). Build
# either with: zig build --release -Dtarget=aarch64-linux -Dcommit=<id> -j1
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
repo=$(git -C "$here" rev-parse --show-toplevel)
case $out/ in "$repo"/*) echo "OUTDIR must be outside $repo" >&2; exit 2 ;; esac
paths=(src build.zig build.zig.zon zl4.conf.example)
make() { # name base diff tree
  local dir=$out/$1
  rm -rf "$dir"; mkdir -p "$dir"
  git -C "$repo" archive "$2" "${paths[@]}" | tar -x -C "$dir"
  (cd "$dir" && git apply --whitespace=nowarn "$here/$3")
  local bad=0
  while read -r _mode _type blob path; do
    [[ $(git hash-object "$dir/$path") == "$blob" ]] || { echo "mismatch: $1 $path" >&2; bad=1; }
  done <"$here/$4"
  [[ $(cd "$dir" && find "${paths[@]}" -type f | sort) == $(awk '{print $4}' "$here/$4" | sort) ]] \
    || { echo "file set differs: $1" >&2; bad=1; }
  [[ $bad -eq 0 ]] && echo "$1: $(wc -l <"$here/$4" | tr -d ' ') files match $4"
  return $bad
}
make baseline-4ca9552 3b9f78d baseline-4ca9552-on-3b9f78d.diff baseline-4ca9552.tree.txt
make adapter-f091af3 9c171d1 adapter-f091af3-on-9c171d1.diff adapter-f091af3.tree.txt
