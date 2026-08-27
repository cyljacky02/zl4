#!/bin/bash
# Start backend + one proxy, run a test, stop everything.
B=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
Z=$B/../zig-out/bin/zl4
stopall() {
  pkill -9 -x zl4 2>/dev/null; pkill -9 -x nginx 2>/dev/null
  pkill -9 -x haproxy 2>/dev/null; pkill -9 -f "bench server" 2>/dev/null
  sleep 0.4
}
start_backend() { (setsid nohup $B/bench server 9500 >/tmp/echo.log 2>&1 </dev/null &); sleep 0.6; }
start_proxy() {
  case $1 in
    zl4)     (setsid nohup $Z -c $B/conf/zl4.conf >/tmp/p-zl4.log 2>&1 </dev/null &);;
    nginx)   (setsid nohup nginx -c $B/conf/nginx.conf >/tmp/p-nginx.log 2>&1 </dev/null &);;
    haproxy) (setsid nohup haproxy -f $B/conf/haproxy.cfg >/tmp/p-haproxy.log 2>&1 </dev/null &);;
  esac
  sleep 1.2
}
port_of() { case $1 in zl4) echo 8400;; nginx) echo 8200;; haproxy) echo 8300;; esac; }
rss_of() {
  local total=0
  for p in $(pgrep -x "$1"); do
    local v=$(awk '/VmRSS/{print $2}' /proc/$p/status 2>/dev/null)
    total=$((total + ${v:-0}))
  done
  echo $total
}
