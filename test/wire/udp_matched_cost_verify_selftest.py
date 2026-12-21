"""Offline synthetic consistency checks, never wire evidence.

    python3 -IB test/wire/udp_matched_cost_verify_selftest.py -v
"""
import functools
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

HERE = Path(__file__).resolve().parent
DATA = HERE.parents[1] / 'docs/research/data/2026-12-21-issue184-matched-cost'
sys.path.insert(0, str(HERE))
import udp_matched_cost_lib as L  # noqa: E402
import udp_matched_cost_verify as V  # noqa: E402

KERNEL, BOOT = '6.18.68-061868-generic', 'ee87f85e-cbb3-4693-b763-9cfcd5366afc'
HASHES = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in
          (HERE / f'udp_matched_cost{s}.py' for s in ('', '_calibrate', '_host', '_lib', '_probe', '_selftest', '_summary'))}
MANIFEST = (DATA / 'lane-ab9672d_identity.txt').read_text().splitlines()
BIN = {line.split()[1][4:-4]: (line.split()[0], MANIFEST[i + 1])
       for i, line in enumerate(MANIFEST) if line.endswith('.tmp')}
ALL = ['B', 'T0', 'D', 'Dd', 'T', 'Td', 'X', 'Xm', 'P1', 'P2']


@functools.lru_cache(None)
def traffic(arm, parity):
    """Construct one set of synthetic receipts, then tally all projections
    from it, rather than inventing independent totals for the gates."""
    sent, got, cycles = {}, {}, []
    for c in L.cycle_plan(parity):
        stream = c['scenario'] == 'stream'
        keys, last = [], []
        slow_free = 0.0
        keep = dict(D=82, Dd=54, T=65, Td=45, P1=82, P2=82, X=125).get(arm, 360)
        for o in L.cycle_offers(c['scenario'], c['pattern'], c['first']):
            k, size = o['k'], o['size']
            key = o['listener'], o['f'], L.seq(c['cycle'], k)
            path = 'fast' if o['f'] == 5 else 'slow'
            sent[key] = dict(size=size, path=path, t=o['due'])
            keys.append(key)
            if o['due'] >= 1:
                last.append(key)
            # A missing mutant reply is corrupt, not a proxy rejection.
            if size == 4097 or (arm == 'Xm' and key == ('A0', 0, 0)):
                continue
            slot = k % 150 if stream else k
            if size and slot >= keep:
                continue
            # Serialize the synthetic slow replies instead of assigning an
            # impossible common RTT to a whole burst behind the shaper.
            if path == 'slow':
                charge = size + 42 + 34 * (size > 1472) + 34 * (size > 2952)
                slow_free = max(slow_free, o['due']) + charge / 128000
            got[key] = dict(t=slow_free if path == 'slow' else o['due'] + .001, path=path, unidentified=size == 0)
        tally = L.tally(sent, got, keys)
        cohort = L.tally(sent, got, last) if stream else None
        cycles.append(dict(c, tally=tally, last_second=cohort, gate_ip_bytes=(cohort or tally)['all']['useful_ip_bytes'],
                           stream_slip_ms=2.0 if stream else 0.0))
    return cycles, L.tally(sent, got, sent)


def raw(arm, block):
    build = {'X': 'detach', 'Xm': 'mutant'}.get(arm, 'product')
    enforced = arm not in ('B', 'T0')
    topo = arm in ('P1', 'P2')
    role = dict(B='counterexample', T0='negative-control', Xm='integrity-negative').get(
        arm, 'topology' if topo else 'candidate')
    cycles, busy = traffic(arm, 1 + (block - 1) % 2)
    total = busy['all']
    corrupt = int(arm == 'Xm')
    shed = total['absent'] - 440 - corrupt
    arena = (128 if arm in ('D', 'Dd', 'P1', 'P2') else 64) * 4096 * (2 if topo else 1)
    store = 262144 if arm in ('X', 'Xm') else 0
    tb = dict(B=425984, T0=262144, T=262144, Td=98304, P1=18432).get(arm, 9216)
    tx = tb + 8192
    held = dict(D=112, Dd=75, T=48, Td=25, X=48, Xm=1, P1=56, P2=112).get(arm)
    pending = dict(D=150927, Dd=95959, T=64880, Td=31954, X=297854, Xm=300000, P1=75000, P2=150927).get(arm)
    probe = dict(n=1200, late=0, missing=0, max_ms=1.0, slip_max_ms=5.0, slip_over_10ms=0, late_idx=[])
    label = f'{arm}-b{block}'
    r = dict(arm=arm, block=block, label=label, group='topology' if topo else 'main', role=role,
             kernel=KERNEL, boot_id=BOOT, driver_sha256=HASHES, sha256=BIN[build][0], version=BIN[build][1],
             binary=f'/synthetic/zl4-{build}', scope=f'/sys/fs/cgroup/system.slice/z184-{label}-1-1.scope',
             ceilings=dict(memory_max=96 << 20, cpu_max='200000 100000' if topo else '100000 100000',
                           cpu_s=6.0, conservative_cpu_s=12.0, noise_s=1.5),
             invalid_reasons=[], gate_failures=[], violations=[], protected_failed=False, integrity_failed=False,
             protected=dict(udp=dict(probe, unidentified=300), tcp=dict(probe, unidentified=0),
                            udp_stray=0, tcp_stray=0, tcp_eof=True),
             integrity=dict(corrupt_n=corrupt, wrong_n=0, duplicates=0, oversized_arrived=0, path_mismatch=0,
                            empty_arrived=440, wrong=[], corrupt=[dict(n='A0', f=0, j=0, len=1200)] if corrupt else []),
             busy_total=total, busy=busy, cycles=cycles,
             recovery=dict(offered=12, useful=12, absent=0, late=0, oversized_offered=0, useful_ip_bytes=3936,
                           late_ip_bytes=0, offered_ip_bytes=3936, unidentified_useful=0),
             accounting=dict(proxy_down=dict(oversized=440, malformed=0, admission=0, backlog=0, closing=0,
                                             submission=0, move=0, budget=shed), cell_shed=shed,
                             kernel=dict(rcvbuf_errors=0, client_rcvbuf_errors=0, qdisc_drops=0,
                                         sndbuf_errors=1000, socket_drops=0),
                             absent=total['absent'], explained=440 + shed, unexplained=corrupt,
                             failed_down=0, local_completed_down=5280 + 12 + 1200 - 440 - shed),
             retention=dict(peak_held=held or 64, busy_tb=tb, peak_busy_t=tx,
                            peak_cell_held=held or 0, peak_cell_bytes=pending or 0,
                            cell_buffers_peak=held, cell_bytes_peak=pending,
                            end=dict(held=0, pending_down=0, cell_bytes=0 if enforced else None, kernel_t=0)),
             configured=dict(arena=arena, store=store, busy_sockets=4 if arm == 'P1' else 2,
                             busy_kernel_sndbuf=tb, payload_allowance=arena + store + tb, payload_cap=550502.4),
             memory=dict(total=(30 << 20) + tx, cgroup_peak=30 << 20, peak_udp_tx=tx, tx_charged=False,
                         peak_sampled_current=29 << 20, peak_udp_r_included=2304, overlap_not_added=dict(qdisc_backlog_peak=8192),
                         memory_events=dict(low='0', high='0', max='0', oom='0', oom_kill='0', oom_group_kill='0')),
             cost=dict(proxy_usec=400000, conservative_usec=2400000, offered=5280, noise_s=0.5,
                       probe_usec=400000, driver_usec=9200000, scope_usec=10000000, unattributed_s=2.0,
                       guest=dict(nonidle_s=12.0, softirq_s=1.5, irq_s=0.0, idle_s=228.0, steal_s=0.0, tick_s=0.01),
                       proxy_per_offered_us=75.758, throttled_usec=0, nr_throttled=0),
             qdisc=dict(drops=0), exit={'p0': 0} if arm != 'P2' else {'p0': 0, 'p1': 0})
    if not enforced:
        r['protected']['udp'].update(late=3, max_ms=400.0, late_idx=[41, 42, 43])
        r.update(gate_failures=['protected'], protected_failed=True,
                 violations=['protected udp: 3 late, 0 missing (max 400.0 ms)'])
    if corrupt:
        # The mutant releases its copy immediately: no budget pressure. The
        # contract still requires an actual integrity witness on every Xm.
        r.update(invalid_reasons=['pressure precondition: no budget shed'],
                 gate_failures=['accounting', 'integrity'], integrity_failed=True,
                 violations=["integrity: {'corrupt_n': 1, 'wrong_n': 0, 'duplicates': 0, 'oversized_arrived': 0, 'path_mismatch': 0}",
                             'unexplained absent 1'])
    if arm in ('B', 'T0', 'X', 'Xm'):
        r['gate_failures'].append('useful')
        r['violations'].append('useful-by-deadline below 76800 in cycles [1, 5]')
    return r


@functools.lru_cache(None)
def block_json(b):
    order = ALL if b < 3 else ALL[5:] + ALL[:5]
    return json.dumps([raw(a, b) for a in (order if b % 2 else reversed(order))])


def lane(blocks=(1, 2, 3, 4)):
    return [r for b in blocks for r in json.loads(block_json(b))]


def run(rows):
    return V.verify(rows, kernel=KERNEL, boot=BOOT, blocks=4)


def signed_lane(nonidle, scope_us, residual, noise, conservative_us):
    # Synthetic rows, not wire evidence. Keep clocks matched across arms so
    # the every-row 2x rule does not obscure the signed-residual checks.
    rows = lane()
    for r in rows:
        c = r['cost']
        c['guest'].update(nonidle_s=nonidle, idle_s=round(240 - nonidle, 2), softirq_s=.73)
        c.update(scope_usec=scope_us, driver_usec=scope_us - c['proxy_usec'] - c['probe_usec'],
                 unattributed_s=residual, noise_s=noise, conservative_usec=conservative_us)
    return rows


class Green(unittest.TestCase):
    def test_signed_cpu_differences(self):
        # Two no-proxy clock examples, then a synthetic negative residual.
        # The driver truncates the unrounded floating residual to microseconds.
        for clocks in ((2.59, 2171000, .419, -.311, 819000),
                       (2.58, 2075000, .505, -.225, 904999),
                       (2.07, 2075000, -.005, -.735, 400000)):
            with self.subTest(clocks=clocks):
                v = run(signed_lane(*clocks))
                self.assertEqual(v['status'], 'decided', v['problems'])
                self.assertEqual(v['recommended'], 'D')

    def test_complete_witnessed_lane_decides(self):
        rows = lane()
        d = rows[2]
        self.assertEqual(d['busy_total']['offered_ip_bytes'], 7919120)
        self.assertEqual(d['busy_total']['useful_ip_bytes'], 2145462)
        self.assertEqual(d['cycles'][1]['gate_ip_bytes'], 189044)
        v = run(rows)
        self.assertEqual(v['status'], 'decided', v.get('problems'))
        self.assertEqual(v['recommended'], 'D')

    def test_real_smoke_raw_shape_is_invalid_not_counted(self):
        smoke = json.loads((DATA / 'smoke.jsonl').read_text())
        invalid, fails = V.recompute(smoke)
        self.assertEqual(invalid, ['guest noise 2.767 s > 1.5'])
        self.assertFalse(fails)
        self.assertEqual(run([smoke])['status'], 'invalid-identity')

    def test_consistent_failed_row_is_determinate(self):
        rows = lane()
        rows[2].update(exit={'p0': 1}, gate_failures=['exit'], violations=["proxy exit {'p0': 1}"])
        v = run(rows)
        self.assertEqual(v['status'], 'decided', v.get('problems'))
        self.assertEqual(v['arms']['D']['failures'], ['exit'])
        self.assertEqual(v['recommended'], 'T')


class Red(unittest.TestCase):
    def rejected(self, rows, status=None):
        v = run(rows)
        if status:
            self.assertEqual(v['status'], status, v.get('problems'))
        self.assertNotEqual(v['status'], 'decided')
        self.assertIsNone(v['recommended'])
        self.assertIsNone(v.get('copy_only'))

    def test_signed_exceptions_are_exact_and_recomputed(self):
        for name, change in {
            'stale-noise': lambda r: r['cost'].update(noise_s=-.734),
            'stale-residual': lambda r: r['cost'].update(unattributed_s=-.004),
            'negative-credit': lambda r: r['cost'].update(conservative_usec=395000),
            'nonfinite-noise': lambda r: r['cost'].update(noise_s=float('-inf')),
            'nonfinite-residual': lambda r: r['cost'].update(unattributed_s=float('nan')),
            'negative-counter': lambda r: r['cost'].update(probe_usec=-1),
            'same-name': lambda r: r['cost']['guest'].update(noise_s=-.735),
            'nested-cost': lambda r: r['cycles'][0].update(cost={'unattributed_s': -.005}),
            'signal-exit': lambda r: r['exit'].update(p0=-15),
        }.items():
            with self.subTest(name=name):
                rows = signed_lane(2.07, 2075000, -.005, -.735, 400000)
                change(rows[2])
                self.rejected(rows, 'invalid-contradiction')

    def test_identity(self):
        for change in (lambda r: r.pop('driver_sha256'),
                       lambda r: r.update(driver_sha256={'n/a': '?' * 64}),
                       lambda r: r['driver_sha256'].pop('udp_matched_cost_probe.py'),
                       lambda r: r['driver_sha256'].update({'udp_matched_cost.py': 'f' * 64}),
                       lambda r: r.update(sha256='1' * 64),
                       lambda r: r.update(version='zl4 (unknown commit)')):
            with self.subTest(line=change.__code__.co_firstlineno):
                rows = lane()
                for r in rows:
                    change(r)
                self.rejected(rows, 'invalid-identity')
        for field, value in [('boot_id', 'other'), ('version', 'zl4 (unknown commit)'), ('label', 'smoke-D'),
                             ('group', 'topology'), ('block', 5), ('driver_sha256', {})]:
            with self.subTest(field=field):
                rows = lane()
                rows[2][field] = value
                self.rejected(rows, 'invalid-identity')
        rows = lane()
        x = next(r for r in rows if r['arm'] == 'X')
        x['sha256'], x['version'] = BIN['product']
        self.rejected(rows, 'invalid-identity')

    def test_one_contradiction_blocks_the_lane(self):
        mutations = {
            'missing-busy': lambda r: r['busy_total'].update(useful=0, late=0),
            'overcount': lambda r: r['busy_total'].update(useful=8000),
            'negative': lambda r: r['cost'].update(conservative_usec=-1),
            'impossible-peak': lambda r: r['memory'].update(cgroup_peak=2**30),
            'bad-rtt': lambda r: r['protected']['tcp'].update(max_ms=800),
            'repeated-cycle': lambda r: r.update(cycles=[r['cycles'][0]] * 8),
            'missing-peak': lambda r: r['retention'].update(cell_buffers_peak=None),
            'different-aggregate': lambda r: r['cycles'][0].update(tally={'all': {'useful_ip_bytes': 0}}),
            'nonfinite-noise': lambda r: r['cost'].update(noise_s=float('nan')),
            'nonfinite-raw': lambda r: r['cycles'][0].update(offer_s=float('nan')),
            'negative-raw': lambda r: r['qdisc'].update(window_packets=-1),
            'missing-eof': lambda r: r['protected'].update(tcp_eof=None),
            'impossible-held': lambda r: r['retention'].update(peak_held=0),
            'infinite': lambda r: r['cost']['guest'].update(irq_s=float('inf')),
            'negative-counter': lambda r: r['accounting']['kernel'].update(sndbuf_errors=-1),
            'negative-idle': lambda r: r['cost']['guest'].update(idle_s=-1),
            'nonfinite-throttled': lambda r: r['cost'].update(throttled_usec=float('nan')),
            'bad-completions': lambda r: r['accounting'].update(local_completed_down=0),
            'bad-failures': lambda r: r['accounting'].update(failed_down=9999),
            'bad-group-oom': lambda r: r['memory']['memory_events'].update(oom_group_kill='1'),
            'bad-type': lambda r: r['busy_total'].update(late=False),
            'bad-slip': lambda r: r['protected']['udp'].update(slip_over_10ms=1),
            'bad-probe': lambda r: r['protected']['tcp'].update(missing=1),
            'missing-probe': lambda r: r.pop('protected'),
            'bad-integrity': lambda r: r['integrity'].update(wrong_n=99),
            'missing-counter': lambda r: r['accounting']['proxy_down'].pop('malformed'),
            'bad-explained': lambda r: r['accounting'].update(explained=1),
            'bad-shed': lambda r: r['accounting'].update(cell_shed=0),
            'bad-recovery': lambda r: r['recovery'].update(late=1),
            'bad-peak': lambda r: r['retention'].update(cell_bytes_peak=None),
            'missing-end': lambda r: r['retention']['end'].update(held=None),
            'bad-label': lambda r: r['cycles'][1].update(first='A1'),
            'gate-burst': lambda r: r['cycles'][0].update(gate_ip_bytes=90000),
            'gate-stream': lambda r: r['cycles'][1].update(gate_ip_bytes=90000),
            'missing-cohort': lambda r: r['cycles'][1].pop('last_second'),
            'bad-size': lambda r: r['cycles'][1]['last_second']['by_size']['64'].update(late_ip_bytes=1),
            'bad-path': lambda r: r['busy']['by_path']['slow'].update(offered=0),
            'bad-total': lambda r: r['busy_total'].update(useful_ip_bytes=0),
            'bad-payload': lambda r: r['configured'].update(payload_allowance=123),
            'bad-memory': lambda r: r['memory'].update(total=1 << 30),
            'missing-event': lambda r: r['memory']['memory_events'].pop('oom'),
            'bad-cpu': lambda r: r['cost'].update(conservative_usec=400000),
            'bad-scope': lambda r: r['cost'].update(scope_usec=1),
            'bad-noise': lambda r: r['cost'].update(noise_s=0.1),
            'missing-noise-source': lambda r: r['cost']['guest'].pop('softirq_s'),
            'missing-outcome': lambda r: r.pop('gate_failures'),
            'unexpected-outcome': lambda r: r.update(gate_failures=['unknown']),
            'missing-flag': lambda r: r.pop('protected_failed'),
            'bad-violation': lambda r: r.update(violations=['protected stray replies']),
            'bad-exit': lambda r: r.update(exit={'p0': 1}),
        }
        for name, change in mutations.items():
            with self.subTest(name=name):
                rows = lane()
                change(rows[2])
                self.rejected(rows, 'invalid-contradiction')

    def test_controls_need_raw_witnesses_even_on_invalid_rows(self):
        for change in (lambda r: r['integrity'].update(corrupt_n=0, corrupt=[]),
                       lambda r: r['integrity'].update(corrupt=[]),
                       lambda r: r['integrity']['corrupt'][0].update(len=None),
                       lambda r: r.update(gate_failures=[]),
                       lambda r: r.update(invalid_reasons=['watchdog'])):
            with self.subTest(line=change.__code__.co_firstlineno):
                rows = lane()
                change(next(r for r in rows if r['arm'] == 'Xm'))
                self.rejected(rows, 'invalid-contradiction')
        rows = lane()
        rows[0]['protected']['udp']['late_idx'] = []
        self.rejected(rows, 'invalid-contradiction')

    def test_every_scheduled_row_must_exist_once(self):
        for omitted in (['T0'], ['P1', 'P2']):
            self.rejected([r for r in lane() if r['arm'] not in omitted], 'incomplete')
        self.rejected(lane(blocks=(1, 2, 3)), 'incomplete')
        self.assertEqual(V.verify(lane((1, 2, 3)), KERNEL, BOOT, 3)['status'], 'invalid-identity')
        rows = lane()
        self.rejected(rows + [rows[0]])
        rows[2] = dict(invalid='no output (watchdog or driver crash)', rc=124, label='D-b1')
        self.rejected(rows)

    def test_v1_noise_bound_kept(self):
        rows = lane()
        for r in rows:
            r['cost']['guest'].update(nonidle_s=14.0, idle_s=226.0)
            r['cost'].update(unattributed_s=4.0, conservative_usec=4400000, noise_s=2.5)
            r['invalid_reasons'].insert(0, 'guest noise 2.5 s > 1.5')
        self.rejected(rows, 'invalid-controls')

    def test_ambiguous_json_is_not_evidence(self):
        data = '\n'.join(map(json.dumps, lane())).replace('"gate_ip_bytes":', '"gate_ip_bytes": 0, "gate_ip_bytes":', 1)
        res = subprocess.run([sys.executable, '-IB', str(HERE / 'udp_matched_cost_verify.py'), '/dev/stdin',
                              '--kernel', KERNEL, '--boot', BOOT], input=data, capture_output=True, text=True)
        self.assertEqual(res.returncode, 2, res.stderr)
        self.assertIsNone(json.loads(res.stdout)['recommended'])

    def test_sparse_negative_cli_fixtures(self):
        for case in ('unwitnessed', 'bad_controls', 'inconsistent', 'incomplete_block'):
            rows = []
            for b in range(1, 5):
                for a in ALL:
                    if case == 'incomplete_block' and (b == 4 or a in ('T0', 'P1', 'P2')):
                        continue
                    failures = dict(B=['protected'], T0=['protected'], Xm=['integrity'], D=[]).get(a, ['useful'])
                    row = dict(arm=a, block=b, label=f'{a}-b{b}', group='topology' if a.startswith('P') else 'main',
                               gate_failures=failures, protected_failed=a == 'B', integrity_failed=a == 'Xm',
                               cost=dict(offered=5280, proxy_usec=300000, conservative_usec=1000000))
                    if case == 'bad_controls' and a == 'Xm':
                        row.update(invalid_reasons=['watchdog'])
                    if case == 'inconsistent' and a == 'D':
                        row.update(memory={'total': 2**30}, exit=1, integrity={'wrong_n': 99},
                                   busy_total={'useful_ip_bytes': 0, 'useful': 0, 'absent': 5280})
                    rows.append(json.dumps(row))
            res = subprocess.run([sys.executable, '-IB', str(HERE / 'udp_matched_cost_verify.py'), '/dev/stdin',
                                  '--kernel', KERNEL, '--boot', BOOT], input='\n'.join(rows), capture_output=True, text=True)
            self.assertEqual(res.returncode, 2, (case, res.stderr))
            self.assertIsNone(json.loads(res.stdout)['recommended'])


if __name__ == '__main__':
    unittest.main()
