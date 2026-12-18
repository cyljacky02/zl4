# Throwaway: a COPY of src/udp.zig in which a session moves off a DOWN backend at most once in its life.
# A diagnostic for the overload experiment (udp_overload.py): does bounding the move stop flows from going
# back and forth between overloaded backends? Not part of the change, and never applied to the tree.
import sys
p = sys.argv[1]; s = open(p).read()


def rep(a, b):
    global s
    assert s.count(a) == 1, a
    s = s.replace(a, b)


rep("    replied: bool = false,\n", "    replied: bool = false,\n    moved: bool = false,\n")
rep("""    var found = lookup(w, lid, key);
    if (found) |old| {
        if (!w.listeners[lid].sel.serves(w.sessions.at(old).backend)) {
            closeSession(w, old);
            w.stats.udp_sessions_moved.inc();
            found = null;
        }
    }""", """    var found = lookup(w, lid, key);
    var was_moved = false;
    if (found) |old| {
        if (!w.sessions.at(old).moved and !w.listeners[lid].sel.serves(w.sessions.at(old).backend)) {
            closeSession(w, old);
            w.stats.udp_sessions_moved.inc();
            found = null;
            was_moved = true;
        }
    }""")
rep("""    const s = w.sessions.at(si);
    if (s.inflight >= MAX_INFLIGHT) {""", """    const s = w.sessions.at(si);
    if (was_moved) s.moved = true;
    if (s.inflight >= MAX_INFLIGHT) {""")
open(p, "w").write(s)
