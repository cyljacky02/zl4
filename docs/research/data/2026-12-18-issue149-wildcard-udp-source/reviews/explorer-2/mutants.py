#!/usr/bin/env python3
"""Mutation run for issue 149 tests. Runs inside the lab container.
Each mutant: one textual change to a copy of /w/tree; then the unit tests
named by `filters` are run; a mutant 'survives' if all pass."""
import os, shutil, subprocess, sys, json

MUTANTS = [
    # name, file, old, new
    ("M01_one_replymsg_slot", "src/worker.zig",
     "return &self.reply_msgs[at];", "_ = at;\n        return &self.reply_msgs[0];"),
    ("M02_no_ip_pktinfo_on_v6", "src/pktinfo.zig",
     "                try sys.setOpt(fd, sys.IPPROTO_IPV6, linux.IPV6.RECVPKTINFO, 1);\n                try sys.setOpt(fd, sys.IPPROTO_IP, linux.IP.PKTINFO, 1);",
     "                try sys.setOpt(fd, sys.IPPROTO_IPV6, linux.IPV6.RECVPKTINFO, 1);"),
    ("M03_no_freebind_v6", "src/pktinfo.zig",
     "                try sys.setOpt(fd, sys.IPPROTO_IP, sys.IP_FREEBIND, 1);\n", ""),
    ("M04_no_specdst_check", "src/pktinfo.zig",
     "if (!std.mem.eql(u8, &spec_dst, &dst) or std.mem.allEqual(u8, &dst, 0)) return .{};",
     "if (std.mem.allEqual(u8, &dst, 0)) return .{};"),
    ("M05_no_zero_dst_check", "src/pktinfo.zig",
     "if (!std.mem.eql(u8, &spec_dst, &dst) or std.mem.allEqual(u8, &dst, 0)) return .{};",
     "if (!std.mem.eql(u8, &spec_dst, &dst)) return .{};"),
    ("M06_linklocal_exact_fe80", "src/pktinfo.zig",
     "dst[0] == 0xfe and dst[1] & 0xc0 == 0x80", "dst[0] == 0xfe and dst[1] == 0x80"),
    ("M07_no_min_controllen", "src/udp.zig",
     "[0..@min(out.controllen, l.reach.controlRoom())]", "[0..l.reach.controlRoom()]"),
    ("M08_init_no_replymsgs", "src/worker.zig",
     "if (l.reach != .bound) named_replies = self.ring.sq.sqes.len;", "if (l.reach != .bound) named_replies = 0;"),
    ("M09_ask_after_bind", "src/sys.zig",
     "    try opts.reach.ask(fd);\n", ""),
    ("M10_mapped_prefix_accepted", "src/pktinfo.zig",
     "if (std.mem.eql(u8, dst[0..12], &mapped_prefix)) return null;", ""),
    ("M11_v4_room_too_small_any6", "src/pktinfo.zig",
     ".any6 => @intCast(cmsgSpace(V6_INFO) + cmsgLen(V4_INFO)),", ".any6 => @intCast(cmsgLen(V6_INFO) + cmsgLen(V4_INFO)),"),
    ("M12_controllen_padded", "src/udp.zig",
     ".controllen = control.len,", ".controllen = pktinfo.Source.SIZE,"),
    ("M13_v4_echo_ifindex", "src/pktinfo.zig",
     "return if (reach == .any4) v4(dst) else v4Mapped(dst);",
     "if (reach == .any4) { var s = v4(dst); s.bytes[DATA..][0..4].* = d[0..4].*; return s; } else return v4Mapped(dst);"),
    ("M14_lookup_ignores_from", "src/udp.zig",
     "s.key.eql(key) and s.from.eql(from)", "s.key.eql(key)"),
    ("M15_hash_ignores_from", "src/udp.zig",
     "return @intCast((key.hash() ^ from.hash() ^", "_ = from;\n    return @intCast((key.hash() ^"),
    ("M16_isunspec_no_mapped", "src/sys.zig",
     "return std.mem.allEqual(u8, &self.ip, 0) or std.mem.eql(u8, &self.ip, &mapped_any);",
     "_ = mapped_any;\n        return std.mem.allEqual(u8, &self.ip, 0);"),
    ("M17_multicast6_named", "src/pktinfo.zig",
     "if (dst[0] == 0xff) return .{}; // multicast", ""),
    ("M18_last_info4_wins_first", "src/pktinfo.zig",
     "if (level == SOL_IP and typ == IP_PKTINFO and data.len >= V4_INFO) info4 = data;",
     "if (level == SOL_IP and typ == IP_PKTINFO and data.len >= V4_INFO and info4 == null) info4 = data;"),
    ("M19_v4mapped_from_v6info", "src/pktinfo.zig",
     "return if (reach == .any4) v4(dst) else v4Mapped(dst);",
     "if (reach == .any4) return v4(dst);\n            if (info6) |d6| return v6(d6[0..16].*, 0);\n            return v4Mapped(dst);"),
    ("M20_from_unset_on_open", "src/udp.zig",
     "    s.from = from.*;\n", ""),
    ("M21_reply_stack_msg", "src/udp.zig",
     "        const m = r.w.replyMsg(e);\n",
     "        const S = struct { var one: ReplyMsg = undefined; };\n        const m = &S.one;\n"),
    ("M22_payload_offset_bound", "src/udp.zig",
     "return RECVMSG_HDR + NAME_RESERVED + reach.controlRoom();",
     "_ = reach;\n    return RECVMSG_HDR + NAME_RESERVED;"),
    ("M23_linklocal_ifindex_zero", "src/pktinfo.zig",
     "return v6(dst, if (link_local) std.mem.readInt(u32, d[16..20], .native) else 0);",
     "_ = link_local;\n        return v6(dst, 0);"),
    ("M24_tcp_wildcard_reach", "src/pktinfo.zig",
     "if (proto != .udp or !addr.isUnspecified()) return .bound;",
     "_ = proto;\n        if (!addr.isUnspecified()) return .bound;"),
    ("M25_bound_asks_pktinfo", "src/pktinfo.zig",
     "            .bound => {},\n            .any4 =>", "            .bound => try sys.setOpt(fd, sys.IPPROTO_IP, linux.IP.PKTINFO, 1),\n            .any4 =>"),
    ("M26_ask_after_bind", "src/sys.zig",
     ["    try opts.reach.ask(fd);\n\n    if (opts.stream) {", "    try bind(fd, addr);\n"], ["\n    if (opts.stream) {", "    try bind(fd, addr);\n    try opts.reach.ask(fd);\n"]),
    ("M20b_from_unset_on_open", "src/udp.zig",
     "    s.from = from.*;\n", "    _ = from;\n"),
    ("M27_unreported_relayed_unnamed", "src/udp.zig",
     ["from = pktinfo.Source.learn(l.reach, control) orelse {", "            w.stats.udp_dropped.inc();\n            dropBuffer(w, bid);\n            return;\n        };\n    }"],
     ["from = pktinfo.Source.learn(l.reach, control) orelse blk: {", "            break :blk pktinfo.Source{};\n        };\n    }"]),
    ("M28_linklocal_slash9", "src/pktinfo.zig",
     "dst[0] == 0xfe and dst[1] & 0xc0 == 0x80", "dst[0] == 0xfe and dst[1] & 0x80 == 0x80"),
    ("M31_hashremove_ignores_from", "src/udp.zig",
     "    const b = bucketOf(w, s.lid, s.key, &s.from);\n    var idx = w.buckets[b];", "    const b = bucketOf(w, s.lid, s.key, &pktinfo.Source{});\n    var idx = w.buckets[b];"),
]

FILTERS = ["udp.test", "pktinfo.test", "sys.test.the wildcard", "workers.test.a wildcard", "worker.test.a UDP session"]

def run(tree):
    args = ["/zig/zig", "test", "--cache-dir", f"/w/cache/{os.path.basename(tree)}", "--global-cache-dir", "/w/gcache",
            "--dep", "build_options", "-Mroot=src/main.zig", "-Mbuild_options=/w/build_options.zig"]
    for f in FILTERS: args += ["--test-filter", f]
    try:
        p = subprocess.run(args, cwd=tree, capture_output=True, text=True, timeout=900)
    except subprocess.TimeoutExpired:
        return {"all": (124, "TIMEOUT")}
    out = p.stdout + p.stderr
    lines = out.splitlines()
    bad = [l for l in lines if ("FAIL" in l or "error:" in l or "panic" in l or "Segmentation" in l or "failed" in l)]
    return {"all": (p.returncode, "\n".join(bad[:8] + lines[-3:]))}

def main():
    only = sys.argv[1:]
    results = {}
    for name, fn, old, new in MUTANTS:
        if only and name not in only: continue
        d = f"/w/m/{name}"
        if os.path.exists(d): shutil.rmtree(d)
        shutil.copytree("/w/tree", d)
        path = os.path.join(d, fn)
        src = open(path).read()
        olds = old if isinstance(old, list) else [old]
        news = new if isinstance(new, list) else [new]
        bad = False
        for o, nw in zip(olds, news):
            n = src.count(o)
            if n != 1:
                print(f"{name}: pattern occurs {n} times, skipped", flush=True); bad = True; break
            src = src.replace(o, nw)
        if bad: continue
        open(path, "w").write(src)
        r = run(d)
        killed = [f for f, (rc, _) in r.items() if rc != 0]
        print(f"{name}: {'KILLED by ' + ', '.join(killed) if killed else 'SURVIVED'}", flush=True)
        for f in killed:
            print("   ", f, "->", r[f][1].replace("\n", "\n        "), flush=True)
        results[name] = {f: rc for f, (rc, _) in r.items()}
        shutil.rmtree(d, ignore_errors=True)
    json.dump(results, open("/w/mutants.json", "w"), indent=1)

main()
