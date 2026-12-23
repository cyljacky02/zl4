"""Offline synthetic checks of the DRIVER v2 verifier, never wire evidence.

    python3 -IB test/wire/udp_matched_cost_verify_v2_selftest.py -v

Rows come from the ab9672d verifier self-test's synthetic lane, re-identified
as v2 and given a consistent observer series.
"""
import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import udp_matched_cost_verify as V  # noqa: E402
import udp_matched_cost_verify_selftest as S  # noqa: E402
import udp_matched_cost_verify_v2 as V2  # noqa: E402

KERNEL, BOOT, DRIVERS, BUILDS = V2.manifest()
W0 = 1000.0


def series_for(r, gap_at=None, error_at=None, back_at=None):
    ret, mem = r['retention'], r['memory']
    ser = []
    for i in range(1250):
        due = W0 - .5 + i * .05
        t = due + .0005 + (0.3 if gap_at is not None and i >= gap_at else 0)
        if error_at == i:
            ser.append(dict(t=round(t, 4), due=round(due, 4), read_ms=1.0, error='ReaderError: synthetic'))
            continue
        top = i == 600
        q = dict(packets=i, bytes=i * 100, drops=0, qlen=0, overlimits=0, requeues=0)
        if back_at == i:
            q['packets'] = 0
        ser.append(dict(t=round(t, 4), due=round(due, 4), read_ms=0.5, sockets=20, socket_d=0, qdisc=q,
                        held=ret['peak_held'] if top else 1, cell_held=ret['peak_cell_held'] if top else 0,
                        cell_bytes=ret['peak_cell_bytes'] if top else 0, pending_down=0,
                        busy_t=ret['peak_busy_t'] if top else 0, udp_t=mem['peak_udp_tx'] if top else 0,
                        udp_r=mem['peak_udp_r_included'] if top else 0,
                        qdisc_backlog=mem['overlap_not_added']['qdisc_backlog_peak'] if top else 0,
                        mem_current=mem['peak_sampled_current'] if top else 1))
    return ser


def stats(ser):
    errs = [x for x in ser if 'error' in x]
    ts = [x['t'] for x in ser]
    inside = [t for t in ts if W0 - .5 <= t <= W0 + 62]
    gaps = [b - a for a, b in zip(inside, inside[1:])]
    return dict(samples=len(ser), failed=len(errs), window_samples=len(inside), first_ok=inside[0] <= W0,
                last_ok=inside[-1] >= W0 + 60, gap_max_ms=round(max(gaps) * 1e3, 3),
                read_ms_max=max(x['read_ms'] for x in ser), read_ms_median=sorted(x['read_ms'] for x in ser)[len(ser) // 2])


def v2row(r, d, **kw):
    r = copy.deepcopy(r)
    build = V.ARMS[r['arm']][4]
    r.update(driver_sha256=dict(DRIVERS), driver_version='v2', sha256=BUILDS[build][0], version=BUILDS[build][1])
    ser = series_for(r, **kw)
    errs = [dict(t=x['t'], error=x['error']) for x in ser if 'error' in x]
    blob = json.dumps(dict(label=r['label'], w0=W0, errors=errs, series=ser)).encode()
    (d / f'{r["label"]}.json').write_bytes(blob)
    r['observer'] = dict(version='persistent-netlink-v2', period_ms=50, gap_max_ms=250.0,
                         bracket=dict(sockets=20, locals=[], problems=[]), manifest_inodes=20,
                         stats=stats(ser), series_sha256=hashlib.sha256(blob).hexdigest(), series_file=f'{r["label"]}.json')
    return r


class V2Checks(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = Path(self.tmp.name)
        self.rows = [v2row(r, self.d) for r in S.lane()]

    def tearDown(self):
        self.tmp.cleanup()

    def run_v2(self, rows):
        return V2.verify(rows, KERNEL, BOOT, 4, self.d)

    def test_green_matches_the_frozen_rules(self):
        v = self.run_v2(self.rows)
        ref = S.run(S.lane())
        self.assertEqual(v['status'], ref['status'], v['problems'])
        self.assertEqual(v.get('recommended'), ref.get('recommended'))

    def test_versions_do_not_cross(self):
        self.assertEqual(self.run_v2(S.lane())['status'], 'invalid-identity')
        self.assertEqual(S.run(self.rows)['status'], 'invalid-identity')
        rows = copy.deepcopy(self.rows)
        rows[3]['driver_version'] = 'v1'
        self.assertEqual(self.run_v2(rows)['status'], 'invalid-identity')

    def test_series_tamper_and_absence(self):
        rows = copy.deepcopy(self.rows)
        (self.d / f'{rows[2]["label"]}.json').write_bytes(b'{}')
        self.assertEqual(self.run_v2(rows)['status'], 'invalid-contradiction')
        rows = [v2row(r, self.d) for r in S.lane()]
        (self.d / f'{rows[4]["label"]}.json').unlink()
        self.assertEqual(self.run_v2(rows)['status'], 'invalid-contradiction')

    def test_observer_failures_must_invalidate(self):
        for kw in (dict(error_at=700), dict(gap_at=700)):
            rows = copy.deepcopy(self.rows)
            i = next(k for k, r in enumerate(rows) if r['arm'] == 'D')
            rows[i] = v2row(S.lane()[i], self.d, **kw)
            self.assertEqual(self.run_v2(rows)['status'], 'invalid-contradiction', kw)   # recorded as valid
            reason = 'observer: 1 failed samples' if 'error_at' in kw else \
                f'observer: coverage (gap max {rows[i]["observer"]["stats"]["gap_max_ms"]} ms)'
            rows[i]['invalid_reasons'] = rows[i]['invalid_reasons'] + [reason]
            if 'error_at' in kw:
                rows[i]['retention']['peak_held'] = rows[i]['retention']['peak_held']
            v = self.run_v2(rows)
            self.assertNotEqual(v['status'], 'invalid-contradiction', v['problems'])
            self.assertIn(i, [k for k, r in enumerate(rows) if r['invalid_reasons']])

    def test_counter_back_and_peak_mismatch(self):
        rows = copy.deepcopy(self.rows)
        rows[1] = v2row(S.lane()[1], self.d, back_at=900)
        self.assertEqual(self.run_v2(rows)['status'], 'invalid-contradiction')
        rows = [v2row(r, self.d) for r in S.lane()]
        rows[6]['retention']['peak_busy_t'] += 1
        rows[6]['memory']['peak_udp_tx'] += 0
        self.assertEqual(self.run_v2(rows)['status'], 'invalid-contradiction')

    def test_bracket_problem_is_not_a_valid_row(self):
        rows = copy.deepcopy(self.rows)
        rows[0]['observer']['bracket']['problems'] = ['socket sets differ']
        self.assertEqual(self.run_v2(rows)['status'], 'invalid-contradiction')


if __name__ == '__main__':
    unittest.main()
