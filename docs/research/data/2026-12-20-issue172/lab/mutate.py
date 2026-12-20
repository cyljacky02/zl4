#!/usr/bin/env python3
"""Negative controls for #172: copy SRCDIR (src/, bench/, build.zig,
build.zig.zon) to OUTDIR and apply one named mutation to src/udp.zig.
Each mutation string must occur exactly once.

  mutate.py SRCDIR NAME OUTDIR
"""
import shutil
import sys
from pathlib import Path

MUT = {
    # #162's order: evict, then try to admit a replacement.
    'evict-first': [(
        "    const si = admitSession(w, s.lid, s.key, old) catch |e| {",
        "    const lid = s.lid;\n    const key = s.key;\n    closeSession(w, old);\n"
        "    const si = admitSession(w, lid, key, null) catch |e| {")],
    'no-buffer-check': [("        if (w.br.available() == 0) {", "        if (false) {")],
    'no-sq-check': [("        if (!w.ensureSqRoom(4)) return refuse(w, moving, .submission);", "")],
    'no-up-check': [("    if (moving and !l.group.isUp(bi)) return refuse(w, moving, .no_backend);", "")],
    # a move's refusal entering the new-flow ledger as well
    'flow-ledger': [("    if (moving) w.stats.udp_moves_refused.inc(why) else w.stats.udp_flows_refused.inc(why.flow());",
                     "    if (moving) w.stats.udp_moves_refused.inc(why);\n"
                     "    if (why != .buffers and why != .submission) w.stats.udp_flows_refused.inc(why.flow());")],
    'leak-socket': [("    errdefer sys.closeFd(fd);", "")],
    # the old generation's slot given back while its send is still owed
    'free-old-early': [("    if (old) |idx| closeSession(w, idx);",
                        "    if (old) |idx| {\n        closeSession(w, idx);\n        w.sessions.free(idx);\n    }")],
    'count-twice': [("            error.Deferred => w.stats.udp_moves_deferred.inc(),",
                     "            error.Deferred => { w.stats.udp_moves_deferred.inc(); w.stats.udp_moves_deferred.inc(); },")],
}

src, name, dst = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
shutil.rmtree(dst, ignore_errors=True)
for part in ('src', 'bench'):
    shutil.copytree(src / part, dst / part)
for f in ('build.zig', 'build.zig.zon'):
    shutil.copy2(src / f, dst / f)
p = dst / 'src/udp.zig'
t = p.read_text()
for a, b in MUT[name]:
    assert t.count(a) == 1, (name, a)
    t = t.replace(a, b)
p.write_text(t)
print(dst)
