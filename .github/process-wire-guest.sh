#!/usr/bin/env bash
# Guest root's part of the opt-in Process / Wire lane, in a disposable guest:
#
#   process-wire-guest.sh <binary> <sha256> <revision> <kernel> <arch> <evidence-dir> <uid> <gid>
#
# lane.sh --process-wire boots the pinned kernel and runs this. It makes the
# guest what the runners under test/wire expect of a lab guest, and then runs
# .github/process_wire.py as the unprivileged user <uid>:
#
# - /tmp is a fresh tmpfs, with a copy of the tests and the binary in it, so
#   that nothing under test depends on the shared root filesystem;
# - the traffic-control, link and socket-diagnosis modules are loaded (no
#   driver loads one);
# - the descriptor and locked-memory limits are a distribution's defaults;
# - `sudo -n` works. The guest has none: it shares the runner's files but not
#   their owners, so the runner's setuid sudo is not root's here. In its
#   place are a setuid copy of setpriv on a tmpfs, which only <gid> may run,
#   and a script named sudo that uses it. Editing every runner instead would
#   test something other than what the lab guests ran.
#
# Everything it changes is in this guest's memory, except <evidence-dir>. In a
# lab guest run it in a private mount namespace, holding the timing lock.
set -euo pipefail
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
usage='usage: process-wire-guest.sh <binary> <sha256> <revision> <kernel> <arch> <evidence-dir> <uid> <gid>'
binary=$(readlink -f "${1:?$usage}") sha256=${2:?$usage} revision=${3:?$usage} kernel=${4:?$usage}
arch=${5:?$usage} evidence=$(readlink -f "${6:?$usage}") uid=${7:?$usage} gid=${8:?$usage}
shift 8 # any further ones go to process_wire.py run
fail() { echo "::error::process-wire $kernel: $*"; exit 1; }
[ "$(id -u)" = 0 ] || fail 'the guest setup must run as root'
[[ $uid =~ ^[1-9][0-9]*$ && $gid =~ ^[1-9][0-9]*$ ]] || fail 'the suites need an unprivileged uid and gid'
[ -d "$evidence/$kernel" ] || fail "no evidence directory $evidence/$kernel"
for tool in install mount modprobe setpriv; do
  command -v "$tool" > /dev/null || fail "missing tool: $tool"
done
for module in cls_u32 dummy sch_prio sch_tbf tcp_diag udp_diag veth; do
  modprobe "$module" || fail "missing kernel module: $module"
done

lane=/run/zl4-process-wire
mkdir "$lane"
mount -t tmpfs -o mode=0755 zl4-process-wire "$lane"
mkdir "$lane/bin" "$lane/tmp" "$lane/tmp/zl4" "$lane/tmp/zl4/bench"
chmod 1777 "$lane/tmp"
install -o 0 -g "$gid" -m 4750 "$(command -v setpriv)" "$lane/setpriv-root"
cat > "$lane/bin/sudo" <<EOF
#!/bin/bash
# See process-wire-guest.sh. As sudo does: root with the caller named, a
# clean environment, NAME=value arguments, and no descriptor past stderr.
if [ "\${1-}" != -n ] || [ \$# -lt 2 ]; then echo "sudo (lane stand-in): only -n [NAME=value...] command: \$*" >&2; exit 1; fi
shift
# No redirection of the loop's own: bash keeps the real stderr on a descriptor
# meanwhile, which the loop would close, and every driver's errors were lost.
for fd in /proc/self/fd/*; do
  fd=\${fd##*/}
  if [ "\$fd" -gt 2 ] && [ "\$fd" != 255 ]; then eval "exec \$fd>&-"; fi # 255: this script
done
exec $lane/setpriv-root --reuid=0 --regid=0 --clear-groups env -i PATH=$PATH HOME=/root USER=root LOGNAME=root \\
  LANG=C.UTF-8 TERM=dumb SUDO_UID=\$UID SUDO_GID=$gid "\$@"
EOF
chmod 0755 "$lane/bin/sudo"

here=$(cd "$(dirname "$0")/.." && pwd)
cp -r "$here/.github" "$here/test" "$here/build.zig.zon" "$here/README.md" "$lane/tmp/zl4/"
cp -r "$here/bench/wire" "$lane/tmp/zl4/bench/"
install -m 0755 "$binary" "$lane/tmp/zl4/zl4"
chown -R "$uid:$gid" "$lane/tmp/zl4"
mkdir "$lane/evidence"
mount --bind "$evidence" "$lane/evidence"
mount --bind "$lane/tmp" /tmp
cd /tmp/zl4

ulimit -Hn 524288
ulimit -Sn 1024
ulimit -l 8192
status=0
setpriv --reuid="$uid" --regid="$gid" --clear-groups env -i "PATH=$lane/bin:$PATH" HOME=/tmp LANG=C.UTF-8 TERM=dumb \
  ZL4_TIMING_LOCK=none python3 -IuB .github/process_wire.py run --binary /tmp/zl4/zl4 --sha256 "$sha256" \
  --revision "$revision" --kernel "$kernel" --arch "$arch" --out "$lane/evidence" "$@" \
  < /dev/null || status=$?
# What the kernel said meanwhile. Reported, not judged.
dmesg > "$lane/dmesg.log" 2>&1 || true
setpriv --reuid="$uid" --regid="$gid" --clear-groups cp "$lane/dmesg.log" "$lane/evidence/$kernel/" || true
if grep -E 'BUG:|WARNING:|Oops|blocked for more than' "$lane/dmesg.log"; then
  echo "::warning::process-wire $kernel: the kernel log has the lines above"
fi
exit "$status"
