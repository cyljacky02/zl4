#!/usr/bin/env python3
"""Negative controls for the #187 record: apply one named mutation to a source
tree (the product's, or one that carries #172's movement test adapter). Each
original string must occur exactly once.

  mutate.py TREE NAME      mutate.py --list

None of them delivers anything to a client it is not for by itself: they give
a port away early or miscount, and the drivers stop at that.
"""
import sys
from pathlib import Path

KEEP = "        const last = if (heard(fd)) freshMs() else last_ms + slack_ms;\n"
MUT = {
    # An ended flow's socket is closed at once, as before #187.
    'no-rest': ('reuse', "        const due = last + self.rule.after_ms;\n", "        const due = last + 0 * self.rule.after_ms;\n"),
    # A datagram that reaches a resting port does not start its rest again.
    'deaf': ('reuse', "        if (heard(r.fd)) {\n", "        if (heard(r.fd) and false) {\n"),
    # The rest counts from the end of the flow, not from its last datagram.
    'from-close': ('reuse', KEEP, KEEP.replace('else last_ms + slack_ms', 'else now_ms + 0 * last_ms')),
    # The next run does not look at what the last one used.
    'no-lookup': ('reuse', "        if (left == 0) return source.port;\n", "        if (left == 0 or left > 0) return source.port;\n"),
    # A port still marked in use by a run that is gone counts as rested.
    'trust-lost': ('reuse', "        if (was == in_use) return after_ms;\n", "        if (was == in_use) return 0;\n"),
    # The first run keeps the table's lock, so one beside it has no table.
    'lock-kept': ('reuse', "        defer _ = linux.flock(fd, LOCK_UN);\n", ""),
    # A run that ends in order does not look at what rests.
    'blind-end': ('reuse', "self.free(r.fd, if (heard(r.fd)) freshMs() else ", "self.free(r.fd, if (false) freshMs() else "),
    # A resting port is entered as last used when its rest began.
    'rest-unmarked': ('reuse', "            self.free(fd, last);\n            return false;\n        }\n",
                      "            self.free(fd, last);\n            return false;\n        }\n        if (self.rule.table) |t| if (portOf(fd)) |port| t.used(port, last);\n"),
    # A table that cannot be trusted is no reason to wait.
    'no-wait': ('reuse', "    if (wait > 0) rule.opens_at_ms = freshMs() + wait;\n", ""),
    # A reservation takes a port at the retirement, while the old one rests.
    'refill-early': ('recovery', "            if (rests) |fd| {\n", "            if (rests != null and w.id == 9999) {\n                const fd = rests.?;\n"),
    # A cell's limit of source ports is not asked.
    'no-cell-limit': ('budget', "u.ports.now + reserved < m;\n", "u.ports.now + reserved < m or true;\n"),
    # A resting port keeps its session.
    'rest-is-session': ('udp', "    const rests = if (s.fd_up >= 0) restPort(w, s) else null;\n",
                        "    const rests = if (s.fd_up >= 0) restPort(w, s) else null;\n    if (w.ports.count() > 0) return;\n"),
    # The retiring claim ends when closing begins, not at the last completion.
    'early-release': ('udp', "    w.stats.udp_sessions_retiring.add(1);\n    if (s.budgeted) w.shared.budgets.retire(&w.shared.budgets.ledgers[w.id], s.lid);\n",
                      "    if (s.budgeted) {\n        w.shared.budgets.retire(&w.shared.budgets.ledgers[w.id], s.lid);\n        w.shared.budgets.retired(&w.shared.budgets.ledgers[w.id], s.lid);\n    }\n"),
    # A flow's own retiring generations are not read.
    'no-flow-limit': ('udp', "led.flowRetiring(old)", "0 * led.flowRetiring(old)"),
}
# What a mutation above needs changed with it.
ALSO = {
    # The table would turn the port down in this run too.
    'no-rest': [('reuse', "        if (left == 0) return source.port;\n", "        if (left == 0 or left > 0) return source.port;\n")],
    'early-release': [('udp', "        w.shared.budgets.retired(&w.shared.budgets.ledgers[w.id], s.lid);\n        w.shared.budgets.ledgers[w.id].detach(si);\n",
                       "        w.shared.budgets.ledgers[w.id].detach(si);\n"),
                      ('udp', "    w.stats.udp_sessions_retiring.add(-1);\n", "")],
}


def main():
    if sys.argv[1:] == ['--list']:
        print(*MUT)
        return
    tree, name = Path(sys.argv[1]), sys.argv[2]
    for file, a, b in [MUT[name], *ALSO.get(name, [])]:
        p = tree / f'src/{file}.zig'
        t = p.read_text()
        assert t.count(a) == 1, (name, t.count(a), a)
        p.write_text(t.replace(a, b))


main()
