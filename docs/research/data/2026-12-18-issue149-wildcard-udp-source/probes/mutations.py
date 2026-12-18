#!/usr/bin/env python3
"""Does each test fail when the behaviour it covers is removed?

  python3 mutations.py [checkout]        (Linux, `zig` 0.17 on PATH, no root)

For each mutation: a scratch copy of the tree, one textual change, the diff
that proves the change landed, and the tests that should turn red, run in
Debug. A mutation that does not land, or that no test notices, fails this
script.
"""
import difflib, os, re, shutil, subprocess, sys, tempfile

OPTIONS = ('pub const experimental_zc_slots: u8 = 4;\npub const evidence_events: u24 = 0;\n'
           'pub const zc_slot_used_mask: bool = false;\npub const version: []const u8 = "dev";\n')

# (what is removed, file, old text, new text, test filters)
MUTATIONS = [
    ("replies never name their source", "src/udp.zig",
     "    const queued = if (s.from.named())",
     "    const queued = if (false and s.from.named())",
     ["wildcard listener answers", "IPv6 wildcard listener", "IPv4-mapped wildcard", "one client reaching", "broadcast"]),
    ("the key ignores where the datagram was sent", "src/udp.zig",
     "s.key.eql(key) and s.from.eql(from)) return idx;",
     "s.key.eql(key)) return idx;",
     ["one client reaching"]),
    ("the header's destination is named, group or not", "src/pktinfo.zig",
     "            if (!std.mem.eql(u8, &spec_dst, &dst)) return .{};",
     "            _ = spec_dst;",
     ["broadcast"]),
    ("a datagram the kernel said nothing for is relayed, unnamed", "src/udp.zig",
     "        from = pktinfo.Source.learn(l.reach, control) orelse {",
     "        from = pktinfo.Source.learn(l.reach, control) orelse unreported: {\n"
     "            if (w.now >= 0) break :unreported pktinfo.Source{};",
     ["did not report"]),
    ("every listener answers with SENDMSG", "src/udp.zig",
     "    const queued = if (s.from.named())",
     "    const queued = if (true)",
     ["still answers with a plain send"]),
    ("the IPv4-mapped wildcard is not a wildcard", "src/sys.zig",
     "        return std.mem.allEqual(u8, &self.ip, 0) or std.mem.eql(u8, &self.ip, &mapped_any);",
     "        return std.mem.allEqual(u8, &self.ip, 0) or (false and std.mem.eql(u8, &self.ip, &mapped_any));",
     ["IPv4-mapped wildcard", "wildcard address is recognised", "only a UDP listener bound"]),
    ("the control message is handed over at its padded size", "src/pktinfo.zig",
     "        return self.bytes[0..self.len()];",
     "        return self.bytes[0..@min(SIZE, std.mem.alignForward(usize, self.len(), 8))];",
     ["wildcard listener answers", "control messages match", "byte for byte"]),
    ("the interface index is written in the wrong byte order", "src/pktinfo.zig",
     "        std.mem.writeInt(u32, s.bytes[DATA + 16 ..][0..4], ifindex, .native);",
     "        std.mem.writeInt(u32, s.bytes[DATA + 16 ..][0..4], ifindex, .big);",
     ["pktinfo.test", "IPv6 wildcard listener"]),
    # The next seven were found by an independent review, each passing every test there was.
    ("control data is read to the end of its reserved space, not to what the kernel reported", "src/udp.zig",
     "[0..@min(out.controllen, l.reach.controlRoom())];",
     "[0..l.reach.controlRoom()];",
     ["earlier datagram"]),
    ("a session is removed from the bucket of an unnamed one", "src/udp.zig",
     "fn hashRemove(w: *Worker, si: u32) void {\n    const s = w.sessions.at(si);\n    const b = bucketOf(w, s.lid, s.key, &s.from);",
     "fn hashRemove(w: *Worker, si: u32) void {\n    const s = w.sessions.at(si);\n    const b = bucketOf(w, s.lid, s.key, &pktinfo.Source{});",
     ["in no bucket"]),
    ("a worker maps no headers for named replies", "src/worker.zig",
     "                if (l.reach != .bound) named_replies = self.ring.sq.sqes.len;",
     "                if (l.reach != .bound) named_replies = 0;",
     ["a worker's wildcard UDP listener"]),
    ("a listener bound to one address asks for IP_PKTINFO too", "src/pktinfo.zig",
     "            .bound => {},\n            .any4 => try sys.setOpt(fd, sys.IPPROTO_IP, linux.IP.PKTINFO, 1),",
     "            .bound, .any4 => try sys.setOpt(fd, sys.IPPROTO_IP, linux.IP.PKTINFO, 1),",
     ["still answers with a plain send"]),
    ("`[::]` does not set IP_FREEBIND", "src/pktinfo.zig",
     "                try sys.setOpt(fd, sys.IPPROTO_IP, sys.IP_FREEBIND, 1);",
     "",
     ["IPv6 wildcard listener", "IPv4-mapped wildcard answers"]),
    ("link-local is fe80::/16, not /10", "src/pktinfo.zig",
     "dst[0] == 0xfe and dst[1] & 0xc0 == 0x80;",
     "dst[0] == 0xfe and dst[1] == 0x80;",
     ["interface only for a link-local"]),
    ("the flow table's hash leaves out where the datagram was sent", "src/udp.zig",
     "(key.hash() ^ from.hash() ^ (@as(u64, lid)",
     "(key.hash() ^ (from.hash() & 0) ^ (@as(u64, lid)",
     ["flow table spreads"]),
]


def parse_test_output(log, returncode):
    """Parse Zig 0.17 test runner output without treating SKIP or build errors as kills."""
    # The test runner prints "N/M <test>..." as a test starts and its result after it, on the
    # same line unless the test wrote something in between. No result before the next test or
    # end of a non-zero exit is a crash, never a pass.
    started, status, pending = [], {}, None
    for line in log.splitlines():
        m = re.match(r"\d+/\d+ (.+?)\.\.\.(.*)$", line)
        if m:
            if pending is not None and pending not in status:
                status[pending] = "CRASH" if returncode != 0 else "INCOMPLETE"
            pending = m.group(1)
            started.append(pending)
            line = m.group(2)
        if pending is not None:
            vm = re.match(r"(OK|SKIP|FAIL|LEAK)\b", line)
            if vm:
                status[pending] = vm.group(1)
                pending = None
    if pending is not None and pending not in status:
        status[pending] = "CRASH" if returncode != 0 else "INCOMPLETE"

    sm = re.findall(r"^(?:(\d+) passed; (\d+) skipped; (\d+) failed\.|All (\d+) tests passed\.)$", log, re.M)
    summary_failed = None
    summary_skipped = 0
    if sm:
        last = sm[-1]
        if last[3]:
            summary = "All %s tests passed." % last[3]
            summary_failed = 0
        else:
            summary = "%s passed; %s skipped; %s failed." % (last[0], last[1], last[2])
            summary_skipped = int(last[1])
            summary_failed = int(last[2])
    else:
        tail = log.strip().splitlines()
        summary = "no summary: " + (tail[-1] if tail else "(empty output)")

    failed = [t for t in started if status.get(t) in ("FAIL", "LEAK", "CRASH")]
    skipped = [t for t in started if status.get(t) == "SKIP"]
    incomplete = [t for t in started if status.get(t) == "INCOMPLETE"]
    # A genuine kill requires at least one started test to FAIL, LEAK, or CRASH
    # with a non-zero exit status (and if a summary printed, failed > 0 or a crash).
    killed = bool(failed) and returncode != 0 and (
        summary_failed is None or summary_failed > 0 or any(status.get(t) == "CRASH" for t in failed)
    )
    if not started:
        reason = "BUILD OR FILTER ERROR (no tests ran; exit=%d)" % returncode
        killed = False
    elif incomplete and not killed:
        reason = "INCONCLUSIVE (missing test verdict; exit=%d)" % returncode
    elif not killed:
        if skipped or summary_skipped:
            reason = "NOT NOTICED (%d skipped, 0 failed)" % max(len(skipped), summary_skipped)
        else:
            reason = "NOT NOTICED by any test"
    else:
        reason = None
    return started, status, failed, skipped, summary, killed, reason


def main():
    src = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else subprocess.run(
        ["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=True).stdout.strip())
    work = tempfile.mkdtemp(prefix="zl4-mutations-")
    options = os.path.join(work, "options.zig")
    open(options, "w").write(OPTIONS)
    zig = subprocess.run(["zig", "version"], capture_output=True, text=True).stdout.strip()
    print("# kernel=%s zig=%s; %d mutations, one change each, of the tree at %s" % (os.uname().release, zig, len(MUTATIONS), src))
    missed = 0
    for n, (label, path, old, new, filters) in enumerate(MUTATIONS, 1):
        tree = os.path.join(work, "m%d" % n)
        shutil.copytree(src, tree, ignore=shutil.ignore_patterns(".git", ".zig-cache", "zig-out", "council", "docs"))
        text = open(os.path.join(tree, path)).read()
        print("\n## %d. %s\n" % (n, label))
        if text.count(old) != 1:
            print("DID NOT LAND: the text to change occurs %d times in %s" % (text.count(old), path))
            missed += 1
            continue
        mutated = text.replace(old, new)
        open(os.path.join(tree, path), "w").write(mutated)
        for line in difflib.unified_diff(text.splitlines(), mutated.splitlines(), path, path + " (mutated)", lineterm="", n=0):
            print("    " + line)
        cmd = ["zig", "test", "--dep", "build_options", "-Mroot=src/main.zig", "-Mbuild_options=" + options,
               "--cache-dir", os.path.join(work, "cache")]
        for f in filters:
            cmd += ["--test-filter", f]
        out = subprocess.run(cmd, cwd=tree, capture_output=True, text=True)
        log = out.stdout + out.stderr
        started, status, failed, skipped, summary, killed, reason = parse_test_output(log, out.returncode)
        print()
        for t in started:
            st = status.get(t, "?")
            tag = "red  " if st in ("FAIL", "LEAK", "CRASH") else ("skip " if st == "SKIP" else ("green" if st == "OK" else "unk  "))
            print("    %s  %s" % (tag, t))
        print("\n    %s" % summary)
        if not killed:
            print("    %s" % reason)
            missed += 1
        shutil.rmtree(tree)
    print("\n%d of %d mutations turned at least one test red." % (len(MUTATIONS) - missed, len(MUTATIONS)))
    shutil.rmtree(work, ignore_errors=True)
    sys.exit(1 if missed else 0)


if __name__ == "__main__":
    main()
