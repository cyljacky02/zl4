#!/usr/bin/env python3
"""The check form at zl4's default health timings: does ejecting on refused datagrams save traffic?

A UDP listener whose servers name `check=` (a TCP port on the same address),
with `health on` and nothing else: interval 3 s, timeout 1 s, rise 2, fall 3.
Backend 2's UDP port closes and its TCP port stays up, the case a TCP check
cannot see. Then a new flow at a fixed pace for 30 s.

udp_health_matrix.py's check_slow asks this at a 200 ms interval, where the
check readmits the server before the next flow arrives. This asks it at the
timings an operator gets by default, on a build before the change and after.

  check_default_timings.py <zl4> [seconds between flows, default 0.3] [both]

`both`: backend 2's TCP port closes with its UDP port, as when its process dies.
"""
import os, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import udp_health_matrix as m

pace = float(sys.argv[2]) if len(sys.argv) > 2 else 0.3
b1, b2 = m.Backend(tcp=True), m.Backend(tcp=True)
z = m.Zl4("check_default", "  health on\n", [b1, b2], check=True)
time.sleep(4.0)                      # the first checks pass
b2.close_udp()
both = len(sys.argv) > 3 and sys.argv[3] == "both"
if both: b2.tcp_close()
sent = lost = 0; t0 = time.time(); per10 = [0, 0, 0]; lost10 = [0, 0, 0]
while time.time() - t0 < 30.0:
    k = min(2, int((time.time() - t0) // 10))
    a = m.flows(z, 1, wait=0.1); sent += 1; lost += 1 - a; per10[k] += 1; lost10[k] += 1 - a
    time.sleep(pace)
down, up = z.transitions()
refused = z.stat("udp_refused"); z.stop()
ver = m.subprocess.run([m.ZL4, "-V"], capture_output=True, text=True).stdout.strip().split(" -D")[0]
print("# kernel=%s %s; a new flow every %.2f s for 30 s after backend 2's UDP port closed (%s); default health timings"
      % (os.uname().release, ver, pace, "its TCP check= port closed with it" if both else "its TCP check= port stays up"))
print("new flows %d, unanswered %d (by 10 s thirds: %s); DOWN lines %d, UP lines %d; zl4_udp_refused %s"
      % (sent, lost, ", ".join("%d of %d" % (lost10[i], per10[i]) for i in range(3)), down, up, refused))
