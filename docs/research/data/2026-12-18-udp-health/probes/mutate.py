# Throwaway: prove the new relay tests can fail. Applies one mutation to a COPY of src/udp.zig that undoes
# one part of the change for Issue 156; the test named for that part must then fail. Never run on the tree.
import sys
p, which = sys.argv[1], sys.argv[2]
s = open(p).read()
if which == "move":       # sessions no longer leave a DOWN backend
    a = "if (!w.listeners[lid].sel.serves(w.sessions.at(old).backend)) {"
    b = "if (false and !w.listeners[lid].sel.serves(w.sessions.at(old).backend)) {"
elif which == "send":     # a refusal on a send to the backend is an I/O error again
    a = "else => |e| if (upstream_send and isRefusal(e)) {"
    b = "else => |e| if (false and upstream_send and isRefusal(e)) {"
else:
    raise SystemExit("move or send")
assert s.count(a) == 1
open(p, "w").write(s.replace(a, b))
