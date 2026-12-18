#!/bin/bash
# Independent lifecycle checks for zl4 using strace fault injection (ptrace),
# not the seccomp filters the discovery tarball's stop-check.c used.
#   lifecycle_probe.sh <zl4>
set -u
ZL4=$(readlink -f "$1")
D=$(mktemp -d /tmp/zl4life-XXXX); cd "$D"
echo "# kernel=$(uname -r) zl4=$($ZL4 -V | cut -c1-40) dir=$D"

conf() { # $1 name, extra global lines on stdin
  { echo "workers 1"; echo "affinity off"; echo "buffers 64"; echo "buffer_size 4096"; echo "max_conns 64"; cat; \
    printf 'listen tcp 127.0.0.1:%s {\n  server 127.0.0.1:9\n}\n' "$2"; } > "$1.conf"
}
wait_exit() { # pid seconds -> sets S to the exit status or STILL_RUNNING
  local pid=$1 n=$(( $2 * 10 ))
  while [ $n -gt 0 ]; do
    if ! kill -0 "$pid" 2>/dev/null; then wait "$pid" 2>/dev/null; S=$?; return; fi
    sleep 0.1; n=$((n-1))
  done
  S=STILL_RUNNING
}
zpid_of() { pgrep -P "$1" -x zl4 | head -1; }

# --- control: SIGTERM stops a healthy proxy --------------------------------
conf control 24301 </dev/null
"$ZL4" -c control.conf > control.log 2>&1 & P=$!
sleep 0.5; kill -TERM $P; wait_exit $P 5
echo "control            SIGTERM -> exit=$S  shutting_down_logged=$(grep -c 'shutting down' control.log) final_counters=$(grep -c 'final counters' control.log)"

# --- 03: the signal reader is refused --------------------------------------
for e in EMFILE EPERM ENOSYS; do
  conf sig-$e 24302 </dev/null
  strace -f -qq -o /dev/null -e trace=signalfd4 -e inject=signalfd4:error=$e "$ZL4" -c sig-$e.conf > sig-$e.log 2>&1 & SP=$!
  sleep 0.8; Z=$(zpid_of $SP)
  running=$(grep -c 'workers running' sig-$e.log)
  kill -TERM "$Z"; sleep 1.5
  pend=$(awk '/^ShdPnd/ {print $2}' /proc/$Z/status 2>/dev/null)
  alive=$(kill -0 "$Z" 2>/dev/null && echo yes || echo no)
  kill -KILL "$Z" 2>/dev/null; wait $SP 2>/dev/null
  echo "signalfd4=$e   workers_running_logged=$running  1.5s after SIGTERM: alive=$alive ShdPnd=$pend shutting_down_logged=$(grep -c 'shutting down' sig-$e.log)  startup_error_logged=$(grep -ci 'signal' sig-$e.log)"
done

# --- 04: the worker's ring becomes unusable after a good start --------------
conf ring 24303 </dev/null
strace -f -qq -o /dev/null -e trace=io_uring_enter -e inject=io_uring_enter:error=EAGAIN:when=40+ "$ZL4" -c ring.conf > ring.log 2>&1 & SP=$!
wait_exit $SP 20
echo "ring unusable      exit=$S  fatal_logged=$(grep -c 'ring unusable' ring.log) running_logged=$(grep -c 'workers running' ring.log) final_counters=$(grep -c 'final counters' ring.log) fatal_line_from_main=$(grep -c '^\[error\] fatal' ring.log)"

# --- adjacent: SIGHUP -------------------------------------------------------
conf hup 24304 </dev/null
"$ZL4" -c hup.conf > hup.log 2>&1 & P=$!
sleep 0.5; kill -HUP $P; wait_exit $P 5
echo "SIGHUP             exit=$S (129 = killed by signal 1)  shutting_down_logged=$(grep -c 'shutting down' hup.log) final_counters=$(grep -c 'final counters' hup.log)"

# --- adjacent: configured stats endpoint cannot bind -------------------------
python3 -c 'import socket,time; s=socket.socket(); s.bind(("127.0.0.1",24399)); s.listen(1); time.sleep(6)' & BP=$!
sleep 0.3
echo "stats 127.0.0.1:24399" | conf stats 24305
"$ZL4" -c stats.conf > stats.log 2>&1 & P=$!
sleep 0.8
alive=$(kill -0 $P 2>/dev/null && echo yes || echo no)
kill -TERM $P; wait_exit $P 5; kill $BP 2>/dev/null
echo "stats port taken   still_serving=$alive exit=$S  log: $(grep -i 'stats' stats.log | head -1)"

# --- adjacent: one of two workers fails to start ----------------------------
# (RLIMIT_NOFILE low enough that the second ring cannot be created is fragile;
#  shown from the repo's own fixture log instead: '1/2 workers running'.)

# --- adjacent: a second signal during a long drain ---------------------------
python3 - <<'EOF' &
import socket, time
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", 24391)); s.listen(8)
c, _ = s.accept(); time.sleep(30)
EOF
BP=$!
{ echo "workers 1"; echo "affinity off"; echo "buffers 64"; echo "buffer_size 4096"; echo "max_conns 64"; echo "drain_timeout 20s"; printf 'listen tcp 127.0.0.1:24306 {\n  server 127.0.0.1:24391\n}\n'; } > drain.conf
"$ZL4" -c drain.conf > drain.log 2>&1 & P=$!
sleep 0.5
python3 -c 'import socket,time; c=socket.create_connection(("127.0.0.1",24306)); c.send(b"x"); time.sleep(30)' & CP=$!
sleep 0.5
kill -TERM $P; sleep 1; a1=$(kill -0 $P 2>/dev/null && echo yes || echo no)
kill -TERM $P; kill -INT $P; kill -QUIT $P; sleep 2; a2=$(kill -0 $P 2>/dev/null && echo yes || echo no)
kill $CP $BP 2>/dev/null; wait_exit $P 6
echo "drain, 2nd signal  draining_after_1st=$a1 still_draining_2s_after_TERM+INT+QUIT=$a2 exit_once_client_closed=$S"
