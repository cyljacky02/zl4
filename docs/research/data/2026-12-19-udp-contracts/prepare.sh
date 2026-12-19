#!/usr/bin/env bash
# Recreate only the inputs. Run on a machine with the pinned git objects,
# git 2.56 and patch, at the root of the repo. Output must be a new directory.
set -eu -o pipefail
bundle=$(cd "$(dirname "$0")" && pwd)
mkdir "${1:?give a new directory name}"
out=$(cd "$1" && pwd)
for rev in 77d1c36 293dd2f 91636a3; do
    mkdir "$out/$rev"
    git archive "$rev" src build.zig build.zig.zon 'bench/*.zig' | tar xf - -C "$out/$rev"
done
cp -R "$out/293dd2f" "$out/trial"
patch -d "$out/trial" -p1 < "$bundle/wildcard-mode.patch"
cp -R "$out/293dd2f" "$out/progress"
patch -d "$out/progress" -p1 < "$bundle/single-wake.patch"
# The follow-up compares the same single-wake worker with two parking orders.
cp -R "$out/progress" "$out/lifo"
cp -R "$out/progress" "$out/fifo"
patch -d "$out/fifo" -p1 < "$bundle/follow-up/fifo.patch"
mkdir "$out/follow-up"
cp "$bundle"/follow-up/*.py "$out/follow-up/"
mkdir "$out/barrier"
cp -R "$out/293dd2f" "$out/barrier/candidate"
patch -d "$out/barrier/candidate" -p1 < "$bundle/listener-only.patch"
cp -R "$out/barrier/candidate" "$out/fault"
patch -d "$out/fault" -p1 < "$bundle/refuse-cancel.patch"
ln -s ../293dd2f "$out/barrier/baseline"
for file in balanced.py analyse_balanced.py independent.py restart.py; do
    git show "293dd2f:docs/research/data/2026-12-18-issue149-wildcard-udp-source/reviews/independent-verification/$file" > "$out/barrier/$file"
done
# Diagnostic only: the conflict rows in this fixture expect these exact short labels.
rc=0
git -c merge.conflictStyle=merge merge-tree --write-tree --name-only 293dd2f 91636a3 > "$out/conflicts" || rc=$?
[[ $rc == 1 ]]
mkdir "$out/joint"
git archive "$(head -1 "$out/conflicts")" src build.zig build.zig.zon 'bench/*.zig' | tar xf - -C "$out/joint"
patch -d "$out/joint" -p1 < "$bundle/joint-resolution.patch"
[[ $(git hash-object "$out/joint/src/udp.zig") == 7bdc0d2f66b023708210ab45d4340de5b0b216f8 ]]
cp "$out/trial/src/sys.zig" "$out/joint/src/sys.zig"
for rev in 77d1c36 da6b855; do
    mkdir "$out/ci-$rev"
    git archive "$rev" .github | tar xf - -C "$out/ci-$rev"
done
cp "$bundle"/*.py "$bundle"/uring.c "$bundle"/handoff-run.sh "$bundle"/reader*.sh "$out/"
cp -R "$bundle/prior" "$out/"
