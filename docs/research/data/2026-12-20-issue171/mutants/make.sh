#!/usr/bin/env bash
# make.sh <rev> <mutant> <out.tgz>: the tree of <rev> with mutants/<mutant>.diff
# applied, as a tarball for host-run.sh (TREE_TGZ). Run from the repository root.
set -euo pipefail
rev=$1 m=$2 out=$3
here=$(cd "$(dirname "$0")" && pwd)
t=$(mktemp -d)
git archive "$rev" | tar -xf - -C "$t"
patch -d "$t" -p1 --no-backup-if-mismatch < "$here/$m.diff"
COPYFILE_DISABLE=1 tar --no-xattrs --no-mac-metadata -czf "$out" -C "$t" .
sha256sum "$here/$m.diff" "$out" 2>/dev/null || shasum -a 256 "$here/$m.diff" "$out"
