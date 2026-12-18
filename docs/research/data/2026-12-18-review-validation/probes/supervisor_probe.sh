#!/bin/bash
# What a supervisor does after a worker's ring fails: systemd, Restart=on-failure.
# The ring failure is injected with strace, which passes the exit status on.
# Needs root (systemd-run) and strace.
#   supervisor_probe.sh <zl4-base> <zl4-fix>
set -u
D=$(mktemp -d /tmp/zl4sup-XXXX); chmod 755 "$D"
printf 'workers 1\naffinity off\nbuffers 64\nbuffer_size 4096\nmax_conns 64\ntick 10ms\nlisten tcp 127.0.0.1:24981 {\n  server 127.0.0.1:9\n}\n' > "$D/c"
echo "# kernel=$(uname -r) $(systemctl --version | head -1), unit: Restart=on-failure RestartSec=1"
for which in base fix; do
  [ $which = base ] && Z=$(readlink -f "$1") || Z=$(readlink -f "$2")
  U=zl4-supervisor-probe-$which
  systemctl stop $U 2>/dev/null; systemctl reset-failed $U 2>/dev/null
  systemd-run --quiet --unit=$U -p Restart=on-failure -p RestartSec=1 \
    /usr/bin/strace -f -qq -o /dev/null -e trace=io_uring_enter -e inject=io_uring_enter:error=EAGAIN:when=40+ "$Z" -c "$D/c"
  sleep 10
  echo "$which: after 10 s: $(systemctl show $U -p ActiveState -p SubState -p Result -p ExecMainStatus -p NRestarts | tr '\n' ' ')"
  echo "$which: 'ring unusable' logged $(journalctl -u $U --no-pager 2>/dev/null | grep -c 'ring unusable') time(s)"
  systemctl stop $U 2>/dev/null; systemctl reset-failed $U 2>/dev/null
done
