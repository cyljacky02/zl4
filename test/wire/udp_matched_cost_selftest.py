"""Offline self-test of the #184 matched-cost rules (udp_matched_cost_lib.py).

    python3 -IB test/wire/udp_matched_cost_selftest.py -v

Pure functions only: the schedule, arrival classification, tallies, the
cost rules and the lane verdict of
docs/research/2026-12-21-issue184-matched-cost-contract.md. No network.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import udp_matched_cost_lib as L  # noqa: E402


class Schedule(unittest.TestCase):
    def test_rotation_keeps_every_slot_size_and_spreads_sizes_over_clients(self):
        for k in range(360):
            self.assertEqual(L.slot_size(k), L.SIZES[k % 12])
        per = {f: set() for f in range(6)}
        counts_rot = {f: 0 for f in range(6)}
        counts_old = {f: 0 for f in range(6)}
        for k in range(72):
            per[L.slot_client(k, 'rot')].add(k % 12)   # size position (1200 occurs three times)
        for k in range(360):
            counts_rot[L.slot_client(k, 'rot')] += 1
            counts_old[L.slot_client(k, 'old')] += 1
        self.assertTrue(all(len(s) == 12 for s in per.values()), per)
        self.assertEqual(counts_rot, counts_old)
        old = {f: {k % 12 for k in range(360) if L.slot_client(k, 'old') == f} for f in range(6)}
        self.assertTrue(all(len(s) == 2 for s in old.values()), 'old pattern control: two sizes per client')

    def test_sequence_numbers_are_unique_per_client(self):
        for pattern in ('rot', 'old'):
            seen = set()
            for c in range(8):
                for k in range(360):
                    key = (L.slot_client(k, pattern), L.seq(c, k))
                    self.assertNotIn(key, seen)
                    seen.add(key)

    def test_cycle_plan_balances_scenario_pattern_and_listener_order(self):
        for trial in (1, 2, 3, 4):
            plan = L.cycle_plan(trial)
            self.assertEqual(len(plan), 8)
            combos = {(c['scenario'], c['pattern'], c['first']) for c in plan}
            self.assertEqual(len(combos), 8)
            self.assertLessEqual(plan[-1]['start'] + plan[-1]['length'], L.RECOVERY_AT)
            for a, b in zip(plan, plan[1:]):
                self.assertAlmostEqual(a['start'] + a['length'], b['start'])
        self.assertNotEqual(L.cycle_plan(1)[0]['first'], L.cycle_plan(2)[0]['first'])
        self.assertGreaterEqual(L.WINDOW, 60.0)

    def test_offers_match_across_patterns(self):
        for scenario in ('burst', 'stream'):
            a = L.cycle_offers(scenario, 'rot', 'A1')
            b = L.cycle_offers(scenario, 'old', 'A0')
            self.assertEqual(len(a), len(b))
            self.assertEqual(sorted((o['due'], o['size']) for o in a), sorted((o['due'], o['size']) for o in b))
            self.assertEqual(a[0]['listener'], 'A1')
            self.assertEqual(b[0]['listener'], 'A0')
        self.assertEqual(len(L.cycle_offers('burst', 'rot', 'A0')), 720)
        self.assertEqual(len(L.cycle_offers('stream', 'rot', 'A0')), 600)


def arrival(listener, f, t, data, src, path):
    return dict(listener=listener, f=f, t=t, data=data, src=src, path=path)


class Classify(unittest.TestCase):
    def setUp(self):
        self.vip = {('A0', 0): ('10.52.1.1', 27951), ('A0', 5): ('127.0.0.1', 27951)}
        self.sent = {
            ('A0', 0, 7): dict(size=64, t=1.0, cycle=0, path='slow'),
            ('A0', 0, 8): dict(size=0, t=1.1, cycle=0, path='slow'),
            ('A0', 0, 9): dict(size=0, t=1.2, cycle=0, path='slow'),
            ('A0', 5, 7): dict(size=64, t=1.0, cycle=0, path='fast'),
        }

    def test_path_comes_from_the_receiving_socket_and_mismatch_is_wrong(self):
        good = L.payload('A0', 0, 7, 64)
        arr = [arrival('A0', 0, 1.5, good, self.vip[('A0', 0)], 'slow'),
               # a payload built for client 0 arriving on the fast client 5 socket
               arrival('A0', 5, 1.6, good, self.vip[('A0', 5)], 'fast')]
        got, integ = L.classify(arr, self.sent, self.vip)
        self.assertEqual(got[('A0', 0, 7)]['path'], 'slow')
        self.assertEqual(integ['wrong_n'], 1)
        self.assertNotIn(('A0', 5, 7), got)

    def test_wrong_source_duplicate_and_corruption(self):
        good = L.payload('A0', 0, 7, 64)
        arr = [arrival('A0', 0, 1.5, good, self.vip[('A0', 0)], 'slow'),
               arrival('A0', 0, 1.6, good, self.vip[('A0', 0)], 'slow'),
               arrival('A0', 0, 1.7, good, ('10.52.1.9', 1), 'slow'),
               arrival('A0', 0, 1.8, good[:-1] + b'\xff', self.vip[('A0', 0)], 'slow')]
        got, integ = L.classify(arr, self.sent, self.vip)
        self.assertEqual((integ['duplicates'], integ['wrong_n'], integ['corrupt_n']), (1, 1, 1))

    def test_empty_replies_pair_with_earliest_and_are_flagged_unidentified(self):
        arr = [arrival('A0', 0, 1.9, b'', self.vip[('A0', 0)], 'slow')]
        got, integ = L.classify(arr, self.sent, self.vip)
        self.assertIn(('A0', 0, 8), got)
        self.assertTrue(got[('A0', 0, 8)]['unidentified'])
        self.assertNotIn(('A0', 0, 9), got)
        self.assertEqual(integ['empty_arrived'], 1)
        arr = arr * 3
        _, integ = L.classify(arr, self.sent, self.vip)
        self.assertEqual(integ['duplicates'], 1)

    def test_tally_splits_by_path_listener_and_size_with_deadline(self):
        got = {('A0', 0, 7): dict(t=2.5, path='slow', unidentified=False),
               ('A0', 5, 7): dict(t=1.2, path='fast', unidentified=False)}
        t = L.tally(self.sent, got, list(self.sent))
        self.assertEqual((t['all']['offered'], t['all']['useful'], t['all']['late'], t['all']['absent']), (4, 1, 1, 2))
        self.assertEqual(t['all']['useful_ip_bytes'], 92)
        self.assertEqual(t['by_path']['fast']['useful'], 1)
        self.assertEqual(t['by_path']['slow']['late'], 1)
        self.assertEqual(t['by_listener']['A0']['offered'], 4)
        self.assertEqual(t['by_size']['0']['absent'], 2)


def row(arm, block, cpu_us, *, valid=True, fails=(), offered=5292, useful_bytes=100, useful=10, chi=None,
        group='main', integrity_failed=False, protected_failed=False):
    return dict(arm=arm, block=block, group=group, invalid_reasons=[] if valid else ['x'],
                gate_failures=list(fails), integrity_failed=integrity_failed, protected_failed=protected_failed,
                cost=dict(proxy_usec=cpu_us, conservative_usec=chi if chi is not None else cpu_us, offered=offered),
                busy_total=dict(useful_ip_bytes=useful_bytes, useful=useful))


class Cost(unittest.TestCase):
    def test_memory_total_adds_tx_queues_only_when_not_charged_and_never_qdisc(self):
        m = L.memory_total(cgroup_peak=10_000, peak_udp_tx=3_000, qdisc_backlog_peak=2_500, tx_charged=False)
        self.assertEqual(m['total'], 13_000)
        self.assertEqual(m['overlap_not_added']['qdisc_backlog_peak'], 2_500)
        m = L.memory_total(cgroup_peak=10_000, peak_udp_tx=3_000, qdisc_backlog_peak=2_500, tx_charged=True)
        self.assertEqual(m['total'], 10_000)

    def test_every_row_twice_the_minimum_of_feasible_arms(self):
        rows = [row('D', 1, 100), row('D', 2, 200), row('Dd', 1, 201), row('Dd', 2, 150), row('B', 1, 10, fails=['protected'])]
        out = L.cpu_rule(rows, ['D', 'Dd'])
        self.assertEqual(out['minimum_per_offered'], 100 / 5292)
        self.assertEqual(out['failing']['Dd'], [1])
        self.assertEqual(out['failing']['D'], [])

    def test_paired_interval(self):
        lo, hi = L.paired_interval([1.0, 2.0, 3.0, 4.0])
        self.assertAlmostEqual((lo + hi) / 2, 2.5)
        self.assertAlmostEqual(hi - lo, 2 * 3.182 * (1.2909944487 / 2), places=3)
        self.assertIsNone(L.paired_interval([1.0]))


def block(arm, b, **kw):
    return row(arm, b, kw.pop('cpu', 100), **kw)


def lane(extra=(), drop=()):
    rows = []
    for b in (1, 2, 3, 4):
        rows += [block('B', b, fails=['protected'], protected_failed=True),
                 block('T0', b, fails=['protected'], protected_failed=True),
                 block('D', b, useful_bytes=1000, useful=100), block('Dd', b, useful_bytes=900, useful=110),
                 block('T', b, fails=['useful'], useful_bytes=950), block('Td', b, fails=['useful']),
                 block('X', b, useful_bytes=1100, useful=90),
                 block('Xm', b, fails=['integrity'], integrity_failed=True)]
    rows = [r for r in rows if (r['arm'], r['block']) not in drop]
    return rows + list(extra)


class Verdict(unittest.TestCase):
    def test_configuration_arm_over_copy_and_reversal_means_no_single_winner(self):
        v = L.lane_verdict(lane())
        self.assertEqual(v['status'], 'decided')
        self.assertEqual(sorted(v['qualifying']), ['D', 'Dd', 'X'])
        self.assertEqual(v['config_qualifying'], ['D', 'Dd'])
        self.assertIsNone(v['recommended'], 'D has more bytes but Dd more datagrams: no single winner')

    def test_too_few_valid_rows_blocks_selection(self):
        rows = lane()
        for r in rows:
            if r['arm'] == 'Dd' and r['block'] in (1, 2):
                r['invalid_reasons'] = ['clock']
                r['gate_failures'] = []
        v = L.lane_verdict(rows)
        self.assertEqual(v['arms']['Dd']['status'], 'insufficient')
        self.assertEqual(v['arms']['Td']['status'], 'fails', 'a valid failing row is determinate')
        self.assertEqual(v['status'], 'incomplete')
        self.assertIsNone(v['recommended'])

    def test_a_missing_row_is_missing_evidence(self):
        v = L.lane_verdict(lane(drop={('D', 3), ('D', 4)}))
        self.assertEqual(v['arms']['D']['status'], 'insufficient')
        self.assertEqual(v['arms']['D']['missing_blocks'], [3, 4])
        self.assertEqual(v['status'], 'incomplete')

    def test_integrity_negative_must_fail_and_counterexample_must_show(self):
        rows = lane()
        rows = [r for r in rows if r['arm'] != 'Xm'] + [block('Xm', b) for b in (1, 2, 3, 4)]
        self.assertEqual(L.lane_verdict(rows)['status'], 'invalid-controls')
        rows = [r for r in lane() if r['arm'] != 'B'] + [block('B', b) for b in (1, 2, 3, 4)]
        self.assertEqual(L.lane_verdict(rows)['status'], 'invalid-controls')

    def test_single_config_qualifier_is_recommended_and_copy_only_needs_owner(self):
        rows = [r for r in lane() if r['arm'] != 'Dd'] + [block('Dd', b, fails=['protected']) for b in (1, 2, 3, 4)]
        v = L.lane_verdict(rows)
        self.assertEqual(v['recommended'], 'D')
        rows = [r for r in rows if r['arm'] != 'D'] + [block('D', b, fails=['useful']) for b in (1, 2, 3, 4)]
        v = L.lane_verdict(rows)
        self.assertIsNone(v['recommended'])
        self.assertEqual(v['copy_only'], 'X')

    def test_twice_rule_failure_disqualifies(self):
        rows = [r for r in lane() if not (r['arm'] == 'X' and r['block'] == 3)] + [block('X', 3, cpu=201, useful_bytes=1100, useful=90)]
        v = L.lane_verdict(rows)
        self.assertNotIn('X', v['qualifying'])
        self.assertIn('cpu-2x', v['arms']['X']['failures'])

    def test_conservative_clock_also_bound_by_twice_rule(self):
        rows = [r for r in lane() if not (r['arm'] == 'Dd' and r['block'] == 2)] + [block('Dd', 2, cpu=100, chi=500, useful_bytes=900, useful=110)]
        v = L.lane_verdict(rows)
        self.assertNotIn('Dd', v['qualifying'])
        self.assertEqual(v['recommended'], 'D')

    def test_topology_group_is_reported_separately_and_never_selected(self):
        extra = [row(a, b, 100, group='topology') for a in ('P1', 'P2') for b in (1, 2, 3, 4)]
        v = L.lane_verdict(lane(extra=extra))
        self.assertNotIn('P1', v['qualifying'])
        self.assertEqual(sorted(v['topology']['qualifying']), ['P1', 'P2'])
        self.assertNotIn('recommended', v['topology'])


if __name__ == '__main__':
    unittest.main()
