#!/usr/bin/env python3
"""Negative controls for the #172 tip record: apply one named mutation to
src/udp.zig of a source tree that already carries movement-test-adapter.diff.
Each original string must occur exactly once.

  mutate.py TREE NAME      mutate.py --list
"""
import sys
from pathlib import Path

ADMIT = "    const si = admitSession(w, s.lid, s.key, &s.from, old) catch |e| {"
CLAIM = "    errdefer if (claim == .charged) budgets.releaseFlow(lid);"
CALL = "            found = replaceSession(w, old, len) catch |e| return reject(w, .up, bid, if (e == error.Budget) .budget else .move);"
MUT = {
    # A refused move's flow credit is never given back, or is given back twice.
    'leak-claim': [(CLAIM, "")],
    'release-twice': [(CLAIM, "    errdefer if (claim == .charged) {\n        budgets.releaseFlow(lid);\n        budgets.releaseFlow(lid);\n    };")],
    # Its session slot is never given back.
    'leak-slot': [("    errdefer w.sessions.free(si);", "")],
    # No room for the replacement's submissions is asked for.
    'no-sq-check': [("        if (!w.ensureSqRoom(4)) return refuse(w, moving, .submission);", "")],
    # #162's order: the old binding goes before a new one is had.
    'evict-first': [(ADMIT, "    closeSession(w, old);\n" + ADMIT)],
    # A refused move's datagram goes to the DOWN backend after all.
    'forward-down': [(CALL, "            found = replaceSession(w, old, len) catch old;")],
    # A send of a retiring binding is sent again on the flow's new one.
    'replay': [("    // An empty reply was sent without one (`reply`).\n",
                "    if (ud.op == .udp_send_up and s.state == .closing and bid != NILB) if (lookup(w, s.lid, s.key, &s.from)) |ni| {\n"
                "        const off = payloadOffset(w.listeners[s.lid].reach);\n"
                "        _ = linux.sendto(w.sessions.at(ni).fd_up, w.br.data(bid)[off..].ptr, expected, 0, null, 0);\n"
                "    };\n    // An empty reply was sent without one (`reply`).\n")],
    # The trigger goes to the new binding twice.
    'send-twice': [("    s.inflight += 1;\n    s.last_ms = w.now;\n    w.stats.udp_packets_up.inc();",
                    "    if (len == 10 and s.backend == 1) _ = linux.sendto(s.fd_up, w.br.data(bid)[payload_off..].ptr, len, 0, null, 0);\n"
                    "    s.inflight += 1;\n    s.last_ms = w.now;\n    w.stats.udp_packets_up.inc();")],
    # The old binding stays open after the move.
    'old-not-retired': [("    if (old) |idx| closeSession(w, idx);", "")],
    # A move does not take a flow credit for its replacement.
    'no-claim': [("if (budgets.active) budgets.claimFlow(lid) else .uncharged;", "if (budgets.active and !moving) budgets.claimFlow(lid) else .uncharged;")],
    # A deferred move is counted twice.
    'count-twice': [("            error.Deferred => w.stats.udp_moves_deferred.inc(),", "            error.Deferred => w.stats.udp_moves_deferred.add(2),")],
    # Every datagram asks for a move, whatever its backend's health.
    'move-always': [("        if (!l.sel.serves(w.sessions.at(old).backend))", "        if (l.cfg.servers.len == 2)")],
    # A credit is returned at the move, not when the old binding is done.
    'credit-early': [("    if (old) |idx| closeSession(w, idx);",
                      "    if (old) |idx| {\n        const o = w.sessions.at(idx);\n"
                      "        if (o.budgeted) budgets.releaseFlow(o.lid);\n        closeSession(w, idx);\n    }")],
}

if sys.argv[1:] == ['--list']:
    print(*MUT)
    sys.exit(0)
p = Path(sys.argv[1]) / 'src/udp.zig'
t = p.read_text()
for a, b in MUT[sys.argv[2]]:
    assert t.count(a) == 1, (sys.argv[2], t.count(a), a)
    t = t.replace(a, b)
p.write_text(t)
