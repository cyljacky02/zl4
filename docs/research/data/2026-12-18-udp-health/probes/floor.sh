#!/bin/sh
# floor.sh <shell command string>: run it in a Lima VM, by default z156-floor (Debian 13, kernel 6.12.115: the kernel
# floor's pinned sublevel). ZL4_VM names another, such as z156-rec (Ubuntu 26.04 with kernel.org 6.18.68),
# in the worktree (read-only mount). Zig 0.17.0 from the lab dir; builds and caches under ~/o in the VM.
SRC=${ZL4_SRC:-$PWD}   # the worktree, mounted in the VM at the same path
exec limactl shell --workdir "$SRC" ${ZL4_VM:-z156-floor} -- bash -lc "export PATH=$HOME/.cache/zl4-lab/zig-aarch64-linux-0.17.0:\$PATH ZIG_GLOBAL_CACHE_DIR=\$HOME/o/cache/global ZIG_LOCAL_CACHE_DIR=\$HOME/o/cache/local LAB=$HOME/.cache/zl4-lab; $1"
