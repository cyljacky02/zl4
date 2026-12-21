"""Offline negative controls for nlsampler2 parsers (pure bytes, no sockets)."""
import struct, sys, os, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import udp_matched_cost_observer as N

def nl(ty, payload, seq=7, flags=N.NLM_F_MULTI):
    return struct.pack('IHHII', 16 + len(payload), ty, flags, seq, 0) + payload
def rta(ty, payload):
    b = struct.pack('HH', 4 + len(payload), ty) + payload
    return b + bytes((-len(b)) % 4)
def diag(skmem=tuple(range(1, 10)), fam=2, ino=1234, extra=b''):
    m = bytes([fam, 7, 0, 0]) + struct.pack('>HH', 4000, 0) + bytes([127, 0, 0, 1]) + bytes(12) + bytes(16) + struct.pack('I', 0) + bytes(8)
    m += struct.pack('IIIII', 0, 0, 0, 0, ino)
    assert len(m) == 72
    return m + (rta(N.INET_DIAG_SKMEMINFO, struct.pack(f'{len(skmem)}I', *skmem)) if skmem is not None else b'') + extra
def qd(basic=True, queue=True, kind=b'tbf\0'):
    st = (rta(N.TCA_STATS_BASIC, struct.pack('QII', 1000, 10, 0)) if basic else b'') + \
         (rta(N.TCA_STATS_QUEUE, struct.pack('5I', 1, 2, 3, 4, 5)) if queue else b'')
    return struct.pack('BxxxiIII', 0, 3, 0x80000, 0xffffffff, 1) + rta(N.TCA_KIND, kind) + rta(N.TCA_STATS2, st)
done = nl(N.NLMSG_DONE, struct.pack('i', 0))

cases = {
  'good_diag': (lambda: N.parse_diag(N.split_messages(nl(20, diag()) + done, 7, 20)[0][0], 2), True),
  'good_qdisc': (lambda: N.parse_qdisc(N.split_messages(nl(36, qd()) + done, 7, 36)[0][0]), True),
  'empty_read': (lambda: N.split_messages(b'', 7, 20), False),
  'truncated_header': (lambda: N.split_messages(nl(20, diag())[:10], 7, 20), False),
  'truncated_message': (lambda: N.split_messages(nl(20, diag())[:-8], 7, 20), False),
  'dump_intr': (lambda: N.split_messages(nl(20, diag(), flags=N.NLM_F_MULTI | N.NLM_F_DUMP_INTR) + done, 7, 20), False),
  'nlmsg_error': (lambda: N.split_messages(nl(N.NLMSG_ERROR, struct.pack('i', -1) + bytes(16)), 7, 20), False),
  'done_with_error': (lambda: N.split_messages(nl(N.NLMSG_DONE, struct.pack('i', -16)), 7, 20), False),
  'seq_mismatch': (lambda: N.split_messages(nl(20, diag(), seq=8) + done, 7, 20), False),
  'wrong_type': (lambda: N.split_messages(nl(36, qd()) + done, 7, 20), False),
  'missing_skmem': (lambda: N.parse_diag(diag(skmem=None), 2), False),
  'short_skmem_8': (lambda: N.parse_diag(diag(skmem=tuple(range(8))), 2), False),
  'truncated_attr': (lambda: N.parse_diag(diag()[:-4], 2), False),
  'short_diag_msg': (lambda: N.parse_diag(diag()[:60], 2), False),
}
res = {}
for k, (f, ok) in cases.items():
    try:
        v = f(); got = True
    except N.ReaderError as e:
        v = str(e); got = False
    res[k] = dict(expect_ok=ok, ok=got, passed=ok == got, detail=str(v)[:120])
# no-DONE: message without DONE must not be reported as complete
msgs, d = N.split_messages(nl(20, diag()), 7, 20)
res['no_done_not_complete'] = dict(passed=d is False, detail='Reader keeps reading; timeout -> ReaderError')
# qdisc stats missing: completeness is enforced in Reader.qdisc via `seen`
for name, kw in (('qdisc_no_queue', dict(queue=False)), ('qdisc_no_basic', dict(basic=False))):
    seen = N.parse_qdisc(qd(**kw))[4]
    res[name] = dict(passed=seen != {'basic', 'queue'}, detail=f'seen={sorted(seen)} -> Reader.qdisc raises')
print(json.dumps(res, indent=1))
print('ALL PASSED' if all(r['passed'] for r in res.values()) else 'FAILURES')
