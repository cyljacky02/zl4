set -u
id=${ID:?}
Z=${ZIG:?}
R=/home/bread.guest/z167-lab/ckpt-$id-suite-$(date +%s)-$$
mkdir -p "$R/src" && cd "$R/src" && tar -xzf /home/bread.guest/z167-lab/ckpt/tree-$id.tgz
echo "run=$R"; uname -a; cat /proc/sys/kernel/random/boot_id; id; date
sha256sum /home/bread.guest/z167-lab/ckpt/tree-$id.tgz
export ZIG_GLOBAL_CACHE_DIR=$R/zcache
# One exclusive acquisition for every build and test; no nested locks.
(
  flock -x -w 1200 9 || { echo "lock timeout"; exit 3; }
  echo "lock acquired $(date)"
  [[ $("$Z" version) == 0.17.0 ]] || exit 4
  "$Z" fmt --check src build.zig; echo "fmt exit=$?"
  timeout -k 10 900 "$Z" build -j1 --release -Dcommit="$id" --prefix "$R/out"; echo "build exit=$?"
  sha256sum "$R/out/bin/zl4"
  if [[ -n "${MID:-}" ]]; then
    mkdir -p "$R/mid" && tar -xzf /home/bread.guest/z167-lab/ckpt/tree-$MID.tgz -C "$R/mid"
    (cd "$R/mid" && timeout -k 10 900 "$Z" build -j1 --release -Dcommit="$MID" --prefix "$R/mid-out"); echo "mid $MID build exit=$?"
  fi
  echo "== full unit suite $(date)"
  sudo -n timeout -k 10 1500 unshare -n --fork bash -ec '
    [[ $(readlink /proc/self/ns/net) != $(readlink /proc/1/ns/net) ]]
    ip link set lo up
    cd "$1"
    exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
      env HOME=/home/bread.guest ZIG_GLOBAL_CACHE_DIR="$2" "$3" build test -j1 --summary all
  ' _ "$R/src" "$R/zcache" "$Z" > "$R/unit.log" 2>&1; echo "unit exit=$?"
  grep -E 'Build Summary|failed|passed' "$R/unit.log" | tail -8
  echo "done $(date)"
) 9>/tmp/zl4-167-timing.lock
