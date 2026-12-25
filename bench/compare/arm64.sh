#!/bin/bash
# The arm64 suites of #193 in one disposable laboratory guest, as its ordinary user (passwordless sudo):
#
#   arm64.sh BIN_DIR SOURCE.tar COMMIT KERNEL OUT_DIR
#
# BIN_DIR holds build.sh's zl4, SOURCE.tar is `git archive COMMIT`, KERNEL is the version without its suffix.
# The suites run as the CI lane does (.github/process-wire-guest.sh), in a private mount namespace and under the guest's timing
# lock for its whole length, and leave OUT_DIR/product.tar.gz for `qualify.py verdict`. Nothing is overwritten. What it prints
# is no verdict.
set -uo pipefail
bin=$(realpath "$1") tar=$(realpath "$2") commit=$3 kernel=$4 out=$5
[[ $(uname -r) == "$kernel"[-+]* && $(uname -m) == aarch64 ]] || { echo "this is $(uname -rm)" >&2; exit 2; }
mkdir -p "$out"; out=$(realpath "$out")
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
mkdir "$t/tree"; tar -xf "$tar" -C "$t/tree" || exit 2
zl4=$bin/zl4 version=$("$bin/zl4" -V)
[ ! -e "$out/product.tar.gz" ] || { echo "$out/product.tar.gz is there" >&2; exit 2; }
[[ $version == *"($commit)"* ]] || { echo "$zl4 is not of $commit: $version" >&2; exit 2; }
mkdir -p "$t/product/$kernel"
echo "$(date -u +%FT%TZ) every suite of the lane"
flock -x -w 7200 "${ZL4_TIMING_LOCK:-/tmp/zl4-167-timing.lock}" sudo -n unshare -m --propagation private \
  bash "$t/tree/.github/process-wire-guest.sh" "$zl4" "$(sha256sum "$zl4" | cut -d' ' -f1)" "$commit" "$kernel" aarch64 "$t/product" "$(id -u)" "$(id -g)" \
  "--lab-suffix=${version#*"($commit)"}" --minutes 90 > "$t/product/$kernel/console.log" 2>&1 < /dev/null
echo "$(date -u +%FT%TZ) exit $?"; grep -E '^FAIL|::error::|process-wire .* problems' "$t/product/$kernel/console.log" | head -40
sudo -n rmdir /run/zl4-process-wire
tar -czf "$out/product.tar.gz" -C "$t/product" "$kernel" && sha256sum "$out/product.tar.gz"
