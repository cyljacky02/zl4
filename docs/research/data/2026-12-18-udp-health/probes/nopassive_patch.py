# Throwaway: a COPY of src/udp.zig in which refused datagrams do not count towards ejection on a UDP listener
# whose check is a TCP check= (no health_send): the rule one council panelist proposed. For comparison only.
import sys
p = sys.argv[1]; s = open(p).read()
a = '    w.listeners[s.lid].group.reportFailure(s.backend, "relayed datagrams were refused");'
assert s.count(a) == 1
s = s.replace(a, '    if (w.listeners[s.lid].cfg.health.send.len > 0) w.listeners[s.lid].group.reportFailure(s.backend, "relayed datagrams were refused");')
open(p, "w").write(s)
