#!/usr/bin/env python3
"""Negative controls for the #172 tip record, and #173's (`r-`): apply one named
mutation to a source tree that already carries movement-test-adapter.diff.
Each is a list of (original, replacement) in src/udp.zig, or of (file,
original, replacement). Each original string must occur exactly once.

  mutate.py TREE NAME      mutate.py --list
"""
import sys
from pathlib import Path

ADMIT = "    const si = admitSession(w, s.lid, s.key, &s.from, old) catch |e| {"
CLAIM = "    errdefer if (claim == .charged and drawn == null) budgets.releaseFlow(lid);"
CALL = "            found = replaceSession(w, old, len) catch |e| return reject(w, .up, bid, if (e == error.Budget) .budget else .move);"
MUT = {
    # A refused move's flow credit is never given back, or is given back twice.
    'leak-claim': [(CLAIM, "")],
    'release-twice': [(CLAIM, "    errdefer if (claim == .charged and drawn == null) {\n        budgets.releaseFlow(lid);\n        budgets.releaseFlow(lid);\n    };")],
    # Its session slot is never given back.
    'leak-slot': [("    errdefer if (drawn == null) w.sessions.free(si);", "")],
    # No room for the replacement's submissions is asked for.
    'no-sq-check': [("        if (!w.ensureSqRoomKeeping(recovery.SQ_ENTRIES, w.recovery.keepBeside(drawn))) return refuse(w, moving, .submission);", "")],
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

    # A funded cell's replacement takes what is free, as before #173.
    'r-unfunded': [('recovery', "        if (p.cell != cell) continue;", "        if (p.cell != cell or true) continue;")],
    # With no reservation left it takes Data's capacity instead.
    'r-borrow': [('recovery', "        return error.NoneFree;", "        return null;")],
    # What the old binding held goes to Data, not back to the reservation.
    'r-no-refill': [('recovery', "            if (p.closed) return false;", "            if (p.closed or true) return false;")],
    # What was short stays short: nothing asks again.
    'r-no-retry': [('worker', "            recovery.retry(self);\n", "")],
    # A held socket takes in what reaches it.
    'r-no-guard': [('recovery', "    if (!guard(fd) or !enableReplies(fd) or !guard(fd)) return error.socket;",
                    "    if (!guard(fd) or !enableReplies(fd)) return error.socket;"),
                   ('udp', "    if (drawn != null and !recovery.enableReplies(fd)) return", "    if (drawn != null and !recovery.enableReplies(fd) and false) return")],
    # The socket of a refused replacement is kept for the next one.
    'r-same-socket': [('recovery', "        returnPort(r.fds[@backingInt(family)]);\n        r.fds[@backingInt(family)] = -1;\n"
                       "        r.ports[@backingInt(family)] = 0;\n        self.pool.acquireMissing(w);\n",
                       "        _ = r;\n        _ = family;\n")],
    # A socket is held for IPv4 alone, whatever the servers are.
    'r-ipv4-only': [('recovery', "        for (l.servers) |srv| bits |= @as(u2, 1) << @backingInt(Family.of(srv.addr));",
                     "        for (l.servers) |srv| bits |= (@as(u2, 1) << @backingInt(Family.of(srv.addr))) & 1;")],
    # A drain does not give the reservations back.
    'r-drain-waits': [('worker', "        recovery.close(self);\n        sys.receipt(", "        sys.receipt(")],
}

if sys.argv[1:] == ['--list']:
    print(*MUT)
    sys.exit(0)
for *where, a, b in MUT[sys.argv[2]]:
    p = Path(sys.argv[1]) / f"src/{(where or ['udp'])[0]}.zig"
    t = p.read_text()
    assert t.count(a) == 1, (sys.argv[2], t.count(a), a)
    p.write_text(t.replace(a, b))
