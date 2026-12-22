"""Persistent-socket observer v2 (fail-closed). Same kernel APIs as nlsampler.py
(kept unchanged as attempt 1). Any interrupted, truncated, empty, malformed or
incomplete dump raises ReaderError; it never returns partial counters.
Parsers are pure functions so negative controls can run offline.
"""
import os
import socket
import struct

AF_NETLINK, NETLINK_ROUTE, NETLINK_SOCK_DIAG = 16, 0, 4
SOCK_DIAG_BY_FAMILY, RTM_GETQDISC, RTM_NEWQDISC = 20, 38, 36
NLM_F_REQUEST, NLM_F_MULTI, NLM_F_DUMP, NLM_F_DUMP_INTR = 0x1, 0x2, 0x300, 0x10
NLMSG_ERROR, NLMSG_DONE = 2, 3
MSG_TRUNC = 0x20
INET_DIAG_SKMEMINFO = 7
SKMEM = ['r', 'rb', 't', 'tb', 'f', 'w', 'o', 'bl', 'd']
TCA_KIND, TCA_STATS2 = 1, 7
TCA_STATS_BASIC, TCA_STATS_QUEUE, TCA_STATS_PKT64 = 1, 3, 8
QFIELDS = ['drops', 'backlog', 'qlen', 'packets', 'bytes', 'overlimits', 'requeues']


class ReaderError(Exception):
    pass


def attrs(buf, off, end):
    out = []
    while off < end:
        if end - off < 4:
            raise ReaderError('trailing attribute bytes')
        ln, ty = struct.unpack_from('HH', buf, off)
        if ln < 4 or off + ln > end:
            raise ReaderError(f'truncated attribute type {ty} len {ln}')
        out.append((ty & 0x3fff, bytes(buf[off + 4:off + ln])))
        off += (ln + 3) & ~3
    return out


def split_messages(data, seq, expect_type):
    """One recv() buffer -> (payloads, done). Fail closed on anything odd."""
    msgs, off, done = [], 0, False
    if not data:
        raise ReaderError('empty netlink read (interrupted or closed)')
    while off < len(data):
        if len(data) - off < 16:
            raise ReaderError('truncated netlink header')
        ln, ty, fl, sq, _ = struct.unpack_from('IHHII', data, off)
        if ln < 16 or off + ln > len(data):
            raise ReaderError(f'truncated netlink message len {ln}')
        if sq != seq:
            raise ReaderError(f'seq mismatch {sq} != {seq}')
        if fl & NLM_F_DUMP_INTR:
            raise ReaderError('dump interrupted (NLM_F_DUMP_INTR)')
        if ty == NLMSG_ERROR:
            raise ReaderError(f'netlink error {struct.unpack_from("i", data, off + 16)[0] if ln >= 20 else "?"}')
        if ty == NLMSG_DONE:
            if len(data) >= off + 20 and struct.unpack_from('i', data, off + 16)[0] < 0:
                raise ReaderError('dump ended with error')
            done = True
            off += (ln + 3) & ~3
            if off < len(data):
                raise ReaderError('data after NLMSG_DONE')
            break
        if ty != expect_type:
            raise ReaderError(f'unexpected message type {ty}')
        msgs.append(bytes(data[off + 16:off + ln]))
        off += (ln + 3) & ~3
    return msgs, done


def parse_diag(m, fam):
    if len(m) < 72:
        raise ReaderError('short inet_diag_msg')
    if m[0] != fam:
        raise ReaderError('family mismatch')
    sport = struct.unpack_from('>H', m, 4)[0]
    src = m[8:24]
    inode = struct.unpack_from('I', m, 68)[0]
    addr = socket.inet_ntop(socket.AF_INET if fam == 2 else socket.AF_INET6, src[:4] if fam == 2 else src)
    d = dict(local=f'{addr}:{sport}' if fam == 2 else f'[{addr}]:{sport}', inode=inode)
    sk = [v for t, v in attrs(m, 72, len(m)) if t == INET_DIAG_SKMEMINFO]
    if len(sk) != 1 or len(sk[0]) < 36:
        raise ReaderError(f'missing/short SKMEMINFO for inode {inode}')
    d.update(zip(SKMEM, struct.unpack_from('9I', sk[0])))
    return d


def parse_qdisc(m):
    if len(m) < 20:
        raise ReaderError('short tcmsg')
    ifi, handle, parent = struct.unpack_from('iII', m, 4)
    kind, st, seen = None, {}, set()
    for ty, val in attrs(m, 20, len(m)):
        if ty == TCA_KIND:
            kind = val.rstrip(b'\0').decode()
        elif ty == TCA_STATS2:
            for ty2, v2 in attrs(val, 0, len(val)):
                if ty2 == TCA_STATS_BASIC:
                    if len(v2) < 12:
                        raise ReaderError('short TCA_STATS_BASIC')
                    st['bytes'], st['packets'] = struct.unpack_from('QI', v2)
                    seen.add('basic')
                elif ty2 == TCA_STATS_PKT64:
                    if len(v2) < 8:
                        raise ReaderError('short TCA_STATS_PKT64')
                    st['packets64'] = struct.unpack_from('Q', v2)[0]
                elif ty2 == TCA_STATS_QUEUE:
                    if len(v2) < 20:
                        raise ReaderError('short TCA_STATS_QUEUE')
                    st['qlen'], st['backlog'], st['drops'], st['requeues'], st['overlimits'] = struct.unpack_from('5I', v2)
                    seen.add('queue')
    return ifi, parent, kind, st, seen


class Reader:
    def __init__(self, timeout=1.0):
        self.diag = socket.socket(AF_NETLINK, socket.SOCK_RAW, NETLINK_SOCK_DIAG)
        self.rt = socket.socket(AF_NETLINK, socket.SOCK_RAW, NETLINK_ROUTE)
        for s in (self.diag, self.rt):
            s.bind((0, 0))                       # once per reader lifetime
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
            s.settimeout(timeout)                # a stalled dump is an error, not a short read
        self.seq = 0
        self.ifindex = {}
        self.netns = os.readlink('/proc/thread-self/ns/net')

    def _dump(self, sock, mtype, body, expect):
        self.seq += 1
        sock.send(struct.pack('IHHII', 16 + len(body), mtype, NLM_F_REQUEST | NLM_F_DUMP, self.seq, 0) + body)
        out = []
        while True:
            try:
                data, _, flags, _ = sock.recvmsg(1 << 20)
            except socket.timeout:
                raise ReaderError('dump timed out before NLMSG_DONE')
            if flags & MSG_TRUNC:
                raise ReaderError('MSG_TRUNC on netlink read')
            msgs, done = split_messages(data, self.seq, expect)
            out += msgs
            if done:
                return out

    def udp_sockets(self):
        out = {}
        for fam in (2, 10):
            req = struct.pack('BBBBI', fam, 17, 1 << (INET_DIAG_SKMEMINFO - 1), 0, 0xffffffff) + bytes(48)
            for m in self._dump(self.diag, SOCK_DIAG_BY_FAMILY, req, SOCK_DIAG_BY_FAMILY):
                d = parse_diag(m, fam)
                out[d['inode']] = d
        return out

    def sockets(self, pids, manifest=None):
        """As host.sockets(pids). If manifest (set of inodes that must be visible
        in this netns) is given, any missing inode is an error."""
        own = {}
        for p in pids:
            for fd in os.listdir(f'/proc/{p}/fd'):
                try:
                    tgt = os.readlink(f'/proc/{p}/fd/{fd}')
                except OSError:
                    continue
                if tgt.startswith('socket:['):
                    own.setdefault(int(tgt[8:-1]), []).append(str(p))
        socks = self.udp_sockets()
        if manifest is not None:
            miss = set(manifest) - set(socks)
            if miss:
                raise ReaderError(f'manifest sockets missing from dump: {sorted(miss)}')
        return [dict(pid=own[i][0], **d) for i, d in socks.items() if i in own]

    def qdisc(self, dev):
        if dev not in self.ifindex:
            self.ifindex[dev] = socket.if_nametoindex(dev)
        hits = []
        for m in self._dump(self.rt, RTM_GETQDISC, struct.pack('BxxxiIII', 0, 0, 0, 0, 0), RTM_NEWQDISC):
            ifi, parent, kind, st, seen = parse_qdisc(m)
            if ifi == self.ifindex[dev] and kind == 'tbf':
                if seen != {'basic', 'queue'}:
                    raise ReaderError(f'tbf stats incomplete: {seen}')
                if 'packets64' in st:
                    st['packets'] = st.pop('packets64')
                hits.append({k: st[k] for k in QFIELDS})
        if len(hits) != 1:
            raise ReaderError(f'expected exactly one tbf on {dev}, got {len(hits)}')
        return hits[0]
