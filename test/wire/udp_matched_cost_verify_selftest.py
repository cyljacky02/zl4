"""Red fixtures for the fail-closed #184 matched-cost verifier
(udp_matched_cost_verify.py, a separately versioned successor of the
frozen udp_matched_cost_summary.py, which these fixtures show accepts
unwitnessed, contradictory and incomplete lanes). Thresholds are the
frozen ab9672d ones; nothing here relabels recorded data.

    python3 -IB test/wire/udp_matched_cost_verify_selftest.py -v
"""
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import udp_matched_cost_verify as V  # noqa: E402

KERNEL, BOOT = '6.18.68-061868-generic', 'ee87f85e-cbb3-4693-b763-9cfcd5366afc'
HASHES = {'udp_matched_cost.py': 'a' * 64, 'udp_matched_cost_lib.py': 'b' * 64}
BIN = dict(product=('1' * 64, 'zl4 1.0.0-beta.1 (0b4d138)'), detach=('2' * 64, 'zl4 1.0.0-beta.1 (0b4d138-detach-detach)'),
           mutant=('3' * 64, 'zl4 1.0.0-beta.1 (0b4d138-detach-mutant)'))
ALL = ['B', 'T0', 'D', 'Dd', 'T', 'Td', 'X', 'Xm', 'P1', 'P2']


def raw(arm, block, *, useful_bytes=120000, useful=1700, cpu=400000):
    """A row whose raw fields pass every gate (the arm's controls are made
    to fail below, from raw counters only)."""
    build = {'X': 'detach', 'Xm': 'mutant'}.get(arm, 'product')
    enforced = arm not in ('B', 'T0')
    r = dict(arm=arm, block=block, label=f'{arm}-b{block}', group='topology' if arm in ('P1', 'P2') else 'main',
             kernel=KERNEL, boot_id=BOOT, driver_sha256=dict(HASHES), sha256=BIN[build][0], version=BIN[build][1],
             invalid_reasons=[], gate_failures=[], violations=[], protected_failed=False, integrity_failed=False,
             protected=dict(udp=dict(n=1200, late=0, missing=0, max_ms=1.0, slip_max_ms=5.0, slip_over_10ms=0),
                            tcp=dict(n=1200, late=0, missing=0, max_ms=1.0, slip_max_ms=5.0, slip_over_10ms=0),
                            udp_stray=0, tcp_stray=0),
             integrity=dict(corrupt_n=0, wrong_n=0, duplicates=0, oversized_arrived=0, path_mismatch=0),
             busy_total=dict(offered=5280, useful=useful, late=400, absent=5280 - useful - 400, oversized_offered=440,
                             useful_ip_bytes=useful_bytes),
             recovery=dict(offered=12, useful=12, absent=0),
             accounting=dict(proxy_down=dict(oversized=440, budget=5280 - useful - 400 - 440 if enforced else 0,
                                             admission=0 if enforced else 5280 - useful - 400 - 440),
                             kernel=dict(rcvbuf_errors=0, client_rcvbuf_errors=0, qdisc_drops=0),
                             absent=5280 - useful - 400, explained=5280 - useful - 400, unexplained=0),
             retention=dict(peak_held=128 if arm in ('D', 'Dd') else 64, busy_tb=9216, peak_busy_t=200000,
                            cell_buffers_peak=dict(D=112, Dd=112, P1=56, P2=112).get(arm, 48) if enforced else None,
                            cell_bytes_peak=dict(Dd=90000, Td=30000).get(arm, 100000),
                            end=dict(held=0, pending_down=0, cell_bytes=0, kernel_t=0)),
             cycles=[dict(cycle=c, scenario='burst' if c % 2 == 0 else 'stream', gate_ip_bytes=90000, stream_slip_ms=2.0)
                     for c in range(8)],
             configured=dict(payload_allowance=533504 if arm != 'B' else 688128),
             memory=dict(total=31 << 20, memory_events=dict(max='0', oom='0', oom_kill='0')),
             cost=dict(proxy_usec=cpu, conservative_usec=cpu * 3, offered=5280, noise_s=0.3),
             qdisc=dict(drops=0), exit={'p0': 0} if arm != 'P2' else {'p0': 0, 'p1': 0})
    if arm in ('T', 'Td', 'T0'):
        r['retention']['busy_tb'] = 262144
    return r


def lane(blocks=(1, 2, 3, 4)):
    rows = []
    for b in blocks:
        for a in ALL:
            r = raw(a, b, useful_bytes=130000 if a == 'D' else 120000, useful=1800 if a == 'D' else 1700)
            if a in ('B', 'T0'):
                r['protected']['udp'].update(late=3, max_ms=400.0)
                r['gate_failures'] = ['protected']
                r['protected_failed'] = True
            if a == 'Xm':
                r['integrity'].update(corrupt_n=50, duplicates=4)
                r['gate_failures'] = ['integrity']
                r['integrity_failed'] = True
            if a in ('T', 'Td'):
                r['cycles'][3]['gate_ip_bytes'] = 60000
                r['gate_failures'] = ['useful']
            rows.append(r)
    return rows


def run(rows):
    return V.verify(rows, kernel=KERNEL, boot=BOOT, blocks=4)


class Green(unittest.TestCase):
    def test_complete_witnessed_lane_decides(self):
        v = run(lane())
        self.assertEqual(v['status'], 'decided', v.get('problems'))
        self.assertEqual(v['recommended'], 'D')


class Red(unittest.TestCase):
    def test_missing_driver_hashes_or_identity_fail_closed(self):
        rows = lane()
        for r in rows:
            r.pop('driver_sha256')
        self.assertEqual(run(rows)['status'], 'invalid-identity')
        rows = lane()
        rows[5]['driver_sha256'] = dict(HASHES, **{'udp_matched_cost.py': 'f' * 64})
        self.assertEqual(run(rows)['status'], 'invalid-identity')
        rows = lane()
        rows[7]['boot_id'] = 'other'
        self.assertEqual(run(rows)['status'], 'invalid-identity')
        rows = lane()
        x = next(r for r in rows if r['arm'] == 'X')
        x['sha256'], x['version'] = BIN['product']
        self.assertEqual(run(rows)['status'], 'invalid-identity')

    def test_recorded_pass_contradicted_by_raw_fields(self):
        for mutate in (lambda r: r['memory'].update(total=1 << 30),
                       lambda r: r['integrity'].update(wrong_n=99),
                       lambda r: r.update(exit={'p0': 1}),
                       lambda r: r['busy_total'].update(useful_ip_bytes=0, useful=0, absent=5280),
                       lambda r: r['cost'].update(noise_s=2.7),
                       lambda r: r['protected']['tcp'].update(missing=1)):
            rows = lane()
            mutate(next(r for r in rows if r['arm'] == 'D' and r['block'] == 2))
            v = run(rows)
            self.assertEqual(v['status'], 'invalid-contradiction', v.get('problems'))
            self.assertIsNone(v['recommended'])

    def test_missing_raw_fields_are_unverifiable(self):
        rows = lane()
        d = next(r for r in rows if r['arm'] == 'D' and r['block'] == 1)
        del d['protected']
        self.assertEqual(run(rows)['status'], 'invalid-contradiction')

    def test_controls_need_raw_witnesses(self):
        rows = lane()
        for r in rows:
            if r['arm'] == 'Xm':
                r['integrity'].update(corrupt_n=0, duplicates=0)
                r['gate_failures'] = []
                r['integrity_failed'] = True   # a flag alone is not a witness
        self.assertIn(run(rows)['status'], ('invalid-controls', 'invalid-contradiction'))
        rows = lane()
        for r in rows:
            if r['arm'] == 'Xm':
                r.clear()
                r.update(invalid='no output (watchdog or driver crash)', rc=124, label=f'Xm-b{len(r)}')
        self.assertNotEqual(run(rows)['status'], 'decided')

    def test_every_scheduled_row_must_exist(self):
        rows = [r for r in lane() if r['arm'] != 'T0']
        self.assertEqual(run(rows)['status'], 'incomplete')
        rows = [r for r in lane() if r['arm'] not in ('P1', 'P2')]
        self.assertEqual(run(rows)['status'], 'incomplete')
        self.assertEqual(run(lane(blocks=(1, 2, 3)))['status'], 'incomplete')

    def test_v1_noise_bound_kept(self):
        rows = lane()
        for r in rows:
            r['cost']['noise_s'] = 2.5
            r['invalid_reasons'] = ['guest noise 2.5 s > 1.5']
        v = run(rows)
        self.assertNotEqual(v['status'], 'decided')
        self.assertIsNone(v['recommended'])

    def test_lead_negative_fixtures_fail_closed(self):
        neg = Path('/tmp/zl4-167-approved.6F9Ef5MF/negative-184')
        cases = [neg / f'{c}.jsonl' for c in ('unwitnessed', 'bad_controls', 'inconsistent', 'incomplete_block')]
        if not all(p.exists() for p in cases):
            self.skipTest('lead fixtures not present on this host')
        for p in cases:
            res = subprocess.run([sys.executable, '-IB', str(HERE / 'udp_matched_cost_verify.py'), str(p),
                                  '--kernel', KERNEL, '--boot', BOOT, '--blocks', '4'], capture_output=True, text=True)
            self.assertEqual(res.returncode, 2, (p.name, res.stdout[-400:], res.stderr[-400:]))


if __name__ == '__main__':
    unittest.main()
