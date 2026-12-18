# Throwaway: instrument a COPY of src/udp.zig to name the errno behind zl4_io_errors. Never applied to the worktree.
import sys
p = sys.argv[1]; s = open(p).read()
a = """            .INTR => w.stats.udp_dropped.inc(),
            else => w.stats.io_errors.inc(),"""
assert s.count(a) == 1
s = s.replace(a, """            .INTR => w.stats.udp_dropped.inc(),
            else => {
                sys.warn("[DEBUG-156] send completion errno {s} backend {d}", .{ @tagName(cqe.err()), s.backend });
                w.stats.io_errors.inc();
            },""")
b = """            .CONNREFUSED => {
                w.listeners[s.lid].group.reportFailure(s.backend);"""
assert s.count(b) == 1
s = s.replace(b, """            .CONNREFUSED => {
                sys.warn("[DEBUG-156] recv completion errno CONNREFUSED backend {d}", .{s.backend});
                w.listeners[s.lid].group.reportFailure(s.backend);""")
c = """            else => {
                w.stats.io_errors.inc();
                closeSession(w, si);
            },"""
assert s.count(c) == 1
s = s.replace(c, """            else => {
                sys.warn("[DEBUG-156] recv completion errno {s} backend {d}", .{ @tagName(cqe.err()), s.backend });
                w.stats.io_errors.inc();
                closeSession(w, si);
            },""")
open(p, "w").write(s)
