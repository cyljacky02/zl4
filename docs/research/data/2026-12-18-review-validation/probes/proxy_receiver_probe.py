#!/usr/bin/env python3
"""zl4's PROXY protocol output against a real receiver: dnsdist.

dnsdist is told to require a PROXY header from 127.0.0.0/8 and to answer every
query with the client address it believes, so the answer shows whether the
header was accepted and what it said.

  proxy_receiver_probe.py <zl4>        (needs dnsdist on PATH)
"""
import os, signal, socket, struct, subprocess, sys, tempfile, time

ZL4 = sys.argv[1]
D = tempfile.mkdtemp(prefix="zl4pp-")
DNS_PORT, UDP_PORT, TCP_PORT = 24971, 24972, 24973

QUERY = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + b"\x07example\x03com\x00" + struct.pack("!HH", 1, 1)


def answer_address(msg):
    """The A record of a one-answer response, or a description of what came."""
    if msg is None: return "no answer"
    if len(msg) < 12: return "short message"
    ancount = struct.unpack("!H", msg[6:8])[0]
    if ancount == 0: return "rcode %d, no answer record" % (msg[3] & 15)
    return socket.inet_ntoa(msg[-4:])


def v2_header(src, sport, dst, dport, dgram=True):
    return (b"\r\n\r\n\x00\r\nQUIT\n" + bytes([0x21, 0x12 if dgram else 0x11]) + struct.pack("!H", 12)
            + socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!HH", sport, dport))


def udp_ask(port, payload):
    c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c.settimeout(1.0)
    c.sendto(payload, ("127.0.0.1", port))
    try: return c.recv(4096)
    except socket.timeout: return None
    finally: c.close()


def tcp_ask(port, prefix=b""):
    c = socket.create_connection(("127.0.0.1", port), timeout=2)
    try:
        c.sendall(prefix + struct.pack("!H", len(QUERY)) + QUERY)
        head = c.recv(2)
        if len(head) < 2: return None
        return c.recv(struct.unpack("!H", head)[0])
    except (socket.timeout, OSError):
        return None
    finally: c.close()


open(D + "/dnsdist.conf", "w").write(
    'setLocal("127.0.0.1:%d")\nsetACL({"0.0.0.0/0"})\nsetProxyProtocolACL({"127.0.0.0/8"})\n'
    'addAction(AllRule(), LuaAction(function(dq) return DNSAction.Spoof, dq.remoteaddr:toString() end))\n' % DNS_PORT)
dd = subprocess.Popen(["dnsdist", "--supervised", "--disable-syslog", "-C", D + "/dnsdist.conf"], stdout=open(D + "/dnsdist.log", "w"), stderr=subprocess.STDOUT)
HEAD = "workers 1\naffinity off\nbuffers 64\nbuffer_size 4096\n"
UDP = "listen udp 127.0.0.1:%d {\n  proxy_protocol v2\n  server 127.0.0.1:%d\n}\n" % (UDP_PORT, DNS_PORT)
TCP = "listen tcp 127.0.0.1:%d {\n  proxy_protocol v2\n  server 127.0.0.1:%d\n}\n" % (TCP_PORT, DNS_PORT)
open(D + "/zl4.conf", "w").write(HEAD + UDP + TCP)
zl = subprocess.Popen([ZL4, "-c", D + "/zl4.conf"], stdout=open(D + "/zl4.log", "w"), stderr=subprocess.STDOUT)
time.sleep(1.5)
refused = None
if zl.poll() is not None:
    # A build that refuses proxy_protocol on a UDP listener: say so, and go on with TCP alone.
    refused = ([l for l in open(D + "/zl4.log").read().splitlines() if "proxy_protocol" in l] or ["(no message)"])[0]
    open(D + "/zl4.conf", "w").write(HEAD + TCP)
    zl = subprocess.Popen([ZL4, "-c", D + "/zl4.conf"], stdout=open(D + "/zl4.log", "w"), stderr=subprocess.STDOUT)
    time.sleep(1.0)
try:
    assert dd.poll() is None, open(D + "/dnsdist.log").read()
    assert zl.poll() is None, open(D + "/zl4.log").read()
    ver = subprocess.run(["dnsdist", "--version"], capture_output=True, text=True).stdout.split("\n")[0]
    print("# kernel=%s receiver=%s zl4=%s" % (os.uname().release, ver[:14], subprocess.run([ZL4, "-V"], capture_output=True, text=True).stdout.strip()[:34]))
    print("dnsdist requires a PROXY header from 127.0.0.0/8 and answers with the client address it believes.")
    print("UDP control, header and query in one datagram, announcing 198.51.100.7:  answer = %s" % answer_address(udp_ask(DNS_PORT, v2_header("198.51.100.7", 4242, "127.0.0.1", DNS_PORT) + QUERY)))
    print("UDP control, bare query with no header:                                  answer = %s" % answer_address(udp_ask(DNS_PORT, QUERY)))
    if refused:
        print("UDP through zl4 with proxy_protocol v2:                                   zl4 refuses to start: %s" % refused[:110])
    else:
        got = [answer_address(udp_ask(UDP_PORT, QUERY)) for _ in range(5)]
        print("UDP through zl4 with proxy_protocol v2, five queries:                     answers = %s" % got)
    print("TCP control, header then query, announcing 198.51.100.7:                 answer = %s" % answer_address(tcp_ask(DNS_PORT, v2_header("198.51.100.7", 4242, "127.0.0.1", DNS_PORT, dgram=False))))
    print("TCP through zl4 with proxy_protocol v2:                                   answer = %s" % answer_address(tcp_ask(TCP_PORT)))
finally:
    for p in (zl, dd):
        p.send_signal(signal.SIGTERM)
    for p in (zl, dd):
        try: p.wait(timeout=8)
        except subprocess.TimeoutExpired: p.kill()
