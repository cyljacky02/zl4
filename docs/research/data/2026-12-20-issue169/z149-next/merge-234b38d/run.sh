#!/usr/bin/env bash
# #169 merge verification on the guest. Every build or run takes the guest's
# exclusive timing lock once (flock -x -w 1200), never nested. Zig -j1.
set -uo pipefail
R=$1                      # run dir (absolute)
Z=/home/bread.guest/w/zig-aarch64-linux-0.17.0/zig
L=/tmp/zl4-167-timing.lock
cd "$R"
log() { echo "[$(date +%T)] $*"; }
tar xf m234b38d.tar && tar xf base-91636a3.tar
( cd n695b76f && patch -p1 --no-backup-if-mismatch -s < ../695b76f-on-91636a3.patch ) || { log "PATCH FAIL"; exit 2; }
log "patch applied: $(cd n695b76f && find . -type f | LC_ALL=C sort | xargs sha256sum | sha256sum | cut -c1-16)"

lockrun() { flock -x -w 1200 "$L" "$@"; }

build() { # dir rev
  log "build $1 ($2) waiting for lock"
  ( cd "$1" && lockrun timeout 900 "$Z" build --release -Dcommit="$2" -j1 ) > "$1.build.log" 2>&1
  local rc=$?; log "build $1 rc=$rc"; return $rc
}
unit() { # dir
  log "unit $1 waiting for lock"
  ( cd "$1" && lockrun timeout 900 "$Z" build test -j1 --summary all ) > "$1.unit.log" 2>&1
  local rc=$?; log "unit $1 rc=$rc"; tail -3 "$1.unit.log"; return $rc
}
rows() { # dir outdir scenarios...   (launcher body, own lock, isolated fresh netns per row)
  local src=$R/$1 out=$R/$2; shift 2; mkdir -p "$out"
  local exe=$src/zig-out/bin/zl4 here=$src/test/wire
  { uname -a; cat /proc/sys/kernel/random/boot_id; sha256sum "$exe" "$here/health_evidence.py" "$R/run.sh"; "$exe" --version 2>&1 | head -1; } > "$out/identity.txt"
  for s in "$@"; do
    local name=${s%%:*} order=${s#*:}
    log "row $name $order waiting for lock"
    if lockrun sudo -n timeout 90s unshare -n bash -ec '
        export ISOLATED_NET=$(readlink /proc/self/ns/net)
        [[ $ISOLATED_NET != $(readlink /proc/1/ns/net) ]]
        ip link set lo up
        sysctl -q -w net.ipv4.ip_local_port_range="40000 40031"
        cd "$1"
        exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
          env RUN_DIR="$5" ISOLATED_NET="$ISOLATED_NET" python3 -IuB health_evidence.py "$2" "$3" "$4"
      ' _ "$here" "$name" "$exe" "$order" "$out" > "$out/$name-$order.json" 2> "$out/$name-$order.err"; then
      log "PASS $2 $name $order"
    else
      log "FAIL $2 $name $order (exit $?)"
    fi
  done
}

build m234b38d 234b38d && "$R/m234b38d/zig-out/bin/zl4" --version | head -1
sha256sum m234b38d/zig-out/bin/zl4
rows m234b38d out-m234b38d evidence:ABC evidence:CBA descriptors:AB sendres:AB
unit m234b38d
build n695b76f 695b76f && "$R/n695b76f/zig-out/bin/zl4" --version | head -1
sha256sum n695b76f/zig-out/bin/zl4
rows n695b76f out-n695b76f-patch udp:AB
log "host ip_local_port_range now: $(cat /proc/sys/net/ipv4/ip_local_port_range)"
log DONE
