"""Offline #184 accounting regressions: real CLI, disposable copies of wire receipts."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


CLI = Path(__file__).with_name('udp_retention_summary.py')
DATA = CLI.resolve().parents[2] / 'docs/research/data/2026-12-20-issue184'
LANES = sorted(DATA.glob('*/lane*/rows.jsonl'))


def audit(*paths):
    return subprocess.run([sys.executable, '-IB', CLI, *paths], text=True, capture_output=True, timeout=10)


class ReceiptAudit(unittest.TestCase):
    def planted(self, change, lane=1, *, sort_keys=False):
        source = LANES[lane]
        rows = [json.loads(line) for line in source.read_text().splitlines()]
        change(rows)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'rows.jsonl'
            path.with_name('identity.txt').write_bytes(source.with_name('identity.txt').read_bytes())
            path.write_text(''.join(json.dumps(row, sort_keys=sort_keys) + '\n' for row in rows))
            return audit(path)

    def reject(self, change, lane=1):
        result = self.planted(change, lane)
        self.assertEqual(result.returncode, 2, result.stderr or result.stdout[-200:])
        self.assertIn('INVALID', result.stderr)
        self.assertNotIn('Traceback', result.stderr)

    def judged(self, change, why=None):
        """Lane 2 as today's driver and udp_retention.sh would record it: the
        same measurements, each row judged by wire_verdict.py (#167)."""
        source = LANES[1]
        old = '444dd74a41abe6002718d4116305a8678cff9bd7ef8601ed4f0d4a3863959475'
        new = hashlib.sha256(CLI.with_name('udp_retention.py').read_bytes()).hexdigest()
        rows = [json.loads(line) for line in source.read_text().splitlines()]
        for r in rows:
            verdict = 'error' if r['label'].startswith('Xm-') else 'fail' if r['violations'] else 'pass'
            r.update(driver_sha256=new, checks={'recorded': verdict == 'pass'}, verdict=verdict,
                     driver_rc={'pass': 0, 'fail': 1, 'error': 2}[verdict], case=r['label'])
        change(rows)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'rows.jsonl'
            identity = source.with_name('identity.txt').read_text()
            self.assertEqual(identity.count(old), 1)
            path.with_name('identity.txt').write_text(identity.replace(old, new))
            path.write_text(''.join(json.dumps(row) + '\n' for row in rows))
            result = audit(path)
        if why is None:
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('Xm caught 4/4', result.stdout)
        else:
            self.assertEqual(result.returncode, 2, result.stderr or result.stdout[-200:])
            self.assertIn('INVALID', result.stderr)
            self.assertIn(why, result.stderr)
            self.assertNotIn('Traceback', result.stderr)

    def test_judged_rows(self):
        self.judged(lambda rows: None)
        crash = dict(case='D-burst-1', arm='D', scenario='burst', label='D-burst-1', verdict='error', driver_rc=124,
                     lines=0, raw_head='', error='0 output lines, want exactly 1 row (watchdog, crash or extra output)')
        self.judged(lambda rows: rows.__setitem__(2, crash), 'judged error row')
        self.judged(lambda rows: rows[2].update(verdict='error', driver_verdict='pass', error='a pass contradicted: x'),
                    'judged error row')
        self.judged(lambda rows: rows[0].update(verdict='pass', driver_rc=0), 'judged verdict')
        self.judged(lambda rows: rows[2].update(driver_rc=1), 'judged verdict')
        self.judged(lambda rows: rows[2].update(verdict='error', driver_rc=2), 'judged verdict')
        self.judged(lambda rows: rows[7].update(verdict='fail', driver_rc=1), 'judged verdict')
        self.judged(lambda rows: rows[2].pop('verdict'), 'judged verdict')
        self.judged(lambda rows: rows[2].pop('checks'), 'incomplete or unsuccessful trial')
        # The archived driver's rows were never judged: a verdict there is planted.
        self.reject(lambda rows: rows[2].update(verdict='pass'))
        self.reject(lambda rows: rows.__setitem__(2, crash))

    def test_row_identity_matches_the_session_and_build(self):
        for field, value in [('boot_id', 'other'), ('kernel', 'other'), ('sha256', '0' * 64),
                             ('driver_sha256', '0' * 64), ('version', 'test'), ('binary', 'zl4-other'),
                             ('role', 'negative-control')]:
            with self.subTest(field=field):
                self.reject(lambda rows: rows[2].update({field: value}))
        self.reject(lambda rows: rows[7].update(sha256=rows[6]['sha256']))
        self.reject(lambda rows: rows[0].update(invalid='watchdog'))
        self.reject(lambda rows: rows[2].update(invalid_reasons=['no pressure']))
        self.reject(lambda rows: rows[7].update(invalid_reasons=['watchdog']))
        self.reject(lambda rows: rows[3].pop('violations'))

    def test_loss_ledger_must_reconcile_even_on_negative_controls(self):
        for key in ('cell_shed', 'explained', 'absent', 'unexplained', 'failed_down', 'local_completed_down'):
            with self.subTest(counter=key):
                self.reject(lambda rows: rows[2]['accounting'].update({key: 1}))
        for key in ('qdisc_drops', 'socket_drops', 'client_rcvbuf_errors', 'rcvbuf_errors'):
            with self.subTest(kernel=key):
                self.reject(lambda rows: rows[0]['accounting']['kernel'].update({key: 1}))
        self.reject(lambda rows: rows[2]['accounting']['proxy_down'].update(budget=183, oversized=31))
        self.reject(lambda rows: rows[2]['accounting']['proxy_down'].update(backlog=-1, move=1))
        self.reject(lambda rows: rows[7]['accounting'].update(unexplained=0))
        self.reject(lambda rows: rows[2]['busy'].update(late=0))
        self.reject(lambda rows: rows[2]['busy'].update(useful_ip_bytes=999999))
        self.reject(lambda rows: rows[2]['busy'].update(offered=0))
        self.reject(lambda rows: rows[8]['busy_last_second'].update(late=0))
        self.reject(lambda rows: rows[2]['recovery'].update(offered=0, useful=0))

    def test_verdict_text_alone_is_not_a_wire_outcome(self):
        for name, change in [
            ('skipped', lambda r: r[2].update(skipped=True)),
            ('failed check', lambda r: r[2].update(check_rc=1)),
            ('proxy killed', lambda r: r[2].update(exit='killed')),
            ('not drained', lambda r: r[2].update(drained=False)),
            ('pending', lambda r: r[2]['retention']['end'].update(pending_down=1)),
            ('cap', lambda r: r[2]['retention'].update(cell_buffers_peak=113)),
            ('pressure', lambda r: r[1]['retention'].update(peak_kernel_t=0)),
            ('wrong config', lambda r: r[2].update(config=r[3]['config'])),
            ('memory', lambda r: r[6]['memory'].update(store=0)),
            ('kernel limit', lambda r: r[2]['memory'].update(busy_kernel_sndbuf=0)),
            ('probe skipped', lambda r: r[2]['protected']['tcp'].update(during=0)),
            ('deadline', lambda r: r[2]['protected']['udp'].update(max_ms=51)),
            ('quiet control', lambda r: r[1]['protected']['udp'].update(late=0, max_ms=1)),
            ('control failed for wrong reason', lambda r: r[0].update(violations=['other'])),
            ('clean mutant', lambda r: r[7].update(integrity=r[6]['integrity'])),
            ('missed mutant', lambda r: r[7].update(violations=[])),
            ('duplicate', lambda r: r[6]['integrity'].update(duplicates=1)),
            ('rule 7', lambda r: r[5].update(violations=[])),
            ('last second', lambda r: r[12].pop('busy_last_second')),
        ]:
            with self.subTest(name=name):
                self.reject(change)

    def test_rule_8_uses_each_row_and_the_contract_clock(self):
        floor = audit(LANES[2])
        self.assertEqual(floor.returncode, 0, floor.stderr)
        # 10 ms T-stream-1 => 20 ms limit. D, Dd and X stream-2 cost 40/30/50 ms.
        self.assertIn('contract stat: qualifies=T', floor.stdout)
        self.assertIn('stat stream: floor=16.67 us/offered', floor.stdout)
        for row in ('D-stream-2', 'Dd-stream-2', 'X-stream-2', 'X-burst-1'):
            self.assertIn('stat over: ' + row, floor.stdout)
        self.assertIn('sensitivity schedstat: qualifies=Dd,T', floor.stdout)
        self.assertIn('sensitivity schedstat median: qualifies=D,Dd,T,X', floor.stdout)
        self.assertIn('schedstat over: D-stream-2', floor.stdout)
        # The older session has no schedstat. Exactly 2x is allowed.
        old = audit(LANES[0])
        self.assertIn('contract stat: qualifies=D,Dd,X', old.stdout)
        self.assertNotIn('sensitivity schedstat:', old.stdout)
        combined = audit(*LANES)
        self.assertEqual(combined.returncode, 1, combined.stderr)
        self.assertIn('common contract qualifiers: none', combined.stdout)
        for key in ('cpu_s', 'per_offered_us', 'vmhwm_kib', 'run_ms'):
            with self.subTest(cpu=key):
                self.reject(lambda rows: rows[2]['cpu'].pop(key))
        self.reject(lambda rows: rows[2]['cpu'].update(cpu_s=float('nan')))
        self.reject(lambda rows: rows[2]['cpu'].update(per_offered_us=1))
        self.reject(lambda rows: rows[2]['cpu'].update(cpu_s=0))

    def test_lane_totals_exclude_recovery_and_mutants_not_oversize(self):
        result = audit(*LANES)
        # Counts and useful bytes also tallied from laneN.out; e.g. lane2 X
        # 133+126+223+231 useful, 157420+156423+325308+337942 useful IP bytes.
        for line in (
            'lane1 all 13440 5896 3201 4343 20157760 6950743 3786236 9420781',
            'lane2 all 13440 5953 3172 4315 20157760 6953316 3752116 9452328',
            'lane3 all 13440 6001 3157 4282 20157760 7025274 3740811 9391675',
            'lane2 X 1920 713 754 453 2879680 977093 822401 1080186',
            'lane2 X/stream 1200 454 501 245 1799800 663250 509622 626928 366620',
            'total all 40320 17850 9530 12940 60473280 20929333 11279163 28264784',
            'total D 5760 2574 639 2547 8639040 2919387 766858 4952795',
            'total X 5760 2197 2267 1296 8639040 2996749 2464475 3177816',
        ):
            self.assertIn(line, result.stdout)

    def test_json_key_order_does_not_change_a_mutant_verdict(self):
        result = self.planted(lambda rows: None, sort_keys=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('Xm caught 4/4', result.stdout)
        self.reject(lambda rows: rows[7]['violations'].__setitem__(0, 'integrity: skipped'))

    def test_incomplete_or_contradictory_samples_are_not_trials(self):
        for change in (
            lambda rows: rows[2]['retention'].pop('peak_kernel_t'),
            lambda rows: rows[2].update(timing={}),
            lambda rows: rows[2]['protected']['tcp'].update(n=10000),
            lambda rows: rows[2]['retention'].update(peak_cell_bytes=-1),
            lambda rows: rows[2]['retention'].update(cell_bytes_peak=0, peak_cell_bytes=0),
            lambda rows: rows[2].update(exit=False),
            lambda rows: rows[2]['cpu'].update(cpu_s=0.0300004),
        ):
            with self.subTest(change=change):
                self.reject(change)

    def test_complete_rotated_matrix_once_per_session(self):
        for i in range(3):
            result = self.planted(lambda rows: None, i)
            self.assertEqual(result.returncode, 0, result.stderr)
        for arm in ('B', 'T0', 'D', 'Xm'):
            with self.subTest(missing=arm):
                self.reject(lambda rows: rows.__setitem__(slice(None), [
                    r for r in rows if not r['label'].startswith(arm + '-')]))
        self.reject(lambda rows: rows.pop(), 0)
        self.reject(lambda rows: rows.append(rows[2]))
        self.reject(lambda rows: rows.__setitem__(3, rows[2]))
        self.reject(lambda rows: rows[2].update(label='D-burst-3'))
        self.reject(lambda rows: rows[2].update(scenario='stream'))
        self.assertEqual(audit(LANES[1], LANES[1]).returncode, 2)


if __name__ == '__main__':
    unittest.main()
