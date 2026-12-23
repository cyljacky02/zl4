"""Offline synthetic checks of the v4 verifier and its export, never wire evidence.

    python3 -IB test/wire/udp_matched_cost_verify_v4_selftest.py -v

The rows are the v3 self-test's synthetic lane under v4 identities, and the
manifest lies in a throwaway repository, where each case commits it as it needs.
"""
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import udp_matched_cost_verify_selftest as S  # noqa: E402
import udp_matched_cost_verify_v3 as V3  # noqa: E402
import udp_matched_cost_verify_v3_selftest as T  # noqa: E402
import udp_matched_cost_verify_v4 as V4  # noqa: E402

REV = 'a' * 40
START = 1_800_000_000
LANES = {'6.12.115': ('6.12.115+deb13.1-cloud-arm64', '00000000-0000-4000-8000-000000000001'),
         '6.18.68': ('6.18.68-061868-generic', '00000000-0000-4000-8000-000000000002')}
BUILDS = {b: (str(i) * 64, f'zl4 1.0.0 ({REV}{s}) -Dtarget=aarch64-linux -Dcpu=generic')
          for i, (b, s) in enumerate((('product', ''), ('detach', '-detach-detach'), ('mutant', '-detach-mutant')))}


def manifest(kernel, boot):
    return '\n'.join([f'kernel {kernel}', f'boot {boot}', *sorted(V4.pinned(V3.MANIFEST.read_text())),
                      *(f'build zl4-{b} {sha} {v}' for b, (sha, v) in BUILDS.items()), f'source {REV} {"f" * 64}']) + '\n'


class V4Checks(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.git('init', '-q')
        self.git('commit', '-q', '--allow-empty', '-m', 'base')
        self.kernel, self.boot = LANES['6.12.115']
        self.text = manifest(self.kernel, self.boot)
        self.run = self.lane('run', self.kernel, self.boot)

    def git(self, *argv, at=START - 60):
        env = dict(os.environ, GIT_COMMITTER_DATE=f'{at} +0000', GIT_AUTHOR_DATE=f'{at} +0000', GIT_CONFIG_GLOBAL='/dev/null')
        sp.run(['git', '-C', str(self.root), '-c', 'user.name=t', '-c', 'user.email=t@t', *argv], check=True, capture_output=True, env=env)

    def commit(self, text, name='m.txt', **kw):
        path = self.root / name
        path.write_text(text)
        self.git('add', name)
        self.git('commit', '-qm', name, **kw)
        return path

    def lane(self, name, kernel, boot, edit=lambda r: None):
        run = self.root / 'home' / name
        (run / 'series').mkdir(parents=True)
        rows = []
        for i, r in enumerate(S.lane()):
            edit(r)
            r = T.v2row(r, run / 'series')
            build = T.V.ARMS[r['arm']][4]
            r.update(kernel=kernel, boot_id=boot, sha256=BUILDS[build][0], version=BUILDS[build][1],
                     binary=f'/home/someone/{name}/zl4-{build}', scope=f'/sys/fs/cgroup/z184-{r["label"]}-{START + 66 * i}-7.scope')
            rows.append(r)
        self.write(run, rows)
        (run / 'calibration.jsonl').write_text('{"step": "calibration"}\n')
        (run / 'blocks.log').write_text('lane complete\n')
        (run / 'identity.txt').write_text(f'Linux some-guest {kernel} aarch64\n{"b" * 64}  /home/someone/drv/udp_matched_cost.sh\n')
        return run

    def write(self, run, rows):
        (run / 'rows.jsonl').write_text(''.join(json.dumps(r) + '\n' for r in rows))

    def rows(self, run):
        return [json.loads(ln) for ln in (run / 'rows.jsonl').read_text().splitlines()]

    def refused(self, path, why):
        v = V4.verify(self.run, path)
        self.assertEqual(v['status'], 'invalid-identity', v)
        self.assertIn(why, str(v['problems']['identity']))

    def test_the_verdict_is_the_frozen_rules_on_either_kernel(self):
        frozen = S.run(S.lane())
        for name, (kernel, boot) in LANES.items():
            v = V4.verify(self.lane(name, kernel, boot), self.commit(manifest(kernel, boot), name))
            self.assertEqual(v['status'], 'decided', v['problems'])
            self.assertEqual((v['kernel'], v['source']), (kernel, REV))
            for k in ('qualifying', 'config_qualifying', 'recommended', 'arms', 'topology'):
                self.assertEqual(v[k], frozen[k], k)

    def test_the_manifest_is_committed_once_unchanged_and_first(self):
        loose = self.root / 'loose.txt'
        loose.write_text(self.text)
        self.refused(loose, 'committed 0 times')
        self.refused(self.commit(self.text, 'late.txt', at=START), 'before the first row')
        path = self.commit(self.text)
        path.write_text(self.text + '# more\n')
        self.refused(path, 'not the committed one')
        self.commit(self.text + '# more\n')
        self.refused(path, 'committed 2 times')

    def test_the_manifest_keeps_to_the_contract(self):
        lib = next(ln for ln in self.text.splitlines() if 'cost_lib.py' in ln)
        for i, (old, new, why) in enumerate((
                (self.kernel, '6.18.60-generic', 'contracted kernel'),
                (lib, lib[:-1] + ('0' if lib[-1] != '0' else '1'), 'v3 driver'),
                (lib + '\n', '', 'v3 driver'),
                (f'source {REV}', 'source aaaaaaa', 'full commit'),
                (f'({REV}) -Dtarget', f'({"c" * 40}) -Dtarget', 'zl4-product is not'),
                (f'({REV}) -Dtarget', f'({REV}) -Drelease=false -Dtarget', 'zl4-product is not'),
                (f'({REV}-detach-mutant)', f'({REV}-detach-detach)', 'zl4-mutant is not'))):
            self.assertIn(old, self.text)
            self.refused(self.commit(self.text.replace(old, new), f'{i}.txt'), why)

    def test_kernels_are_never_pooled(self):
        path = self.commit(self.text)
        mixed, other = self.rows(self.run), self.rows(self.lane('other', *LANES['6.18.68']))
        mixed[5] = other[5]
        self.write(self.run, mixed)
        self.assertEqual(V4.verify(self.run, path)['status'], 'invalid-identity')

    def below_zero(self, label, sampled, recorded):
        """The verdict on a lane where one row's cell byte peaks read as these."""
        def edit(r):
            if r['label'] == label:
                r['retention'].update(peak_cell_bytes=sampled, cell_bytes_peak=recorded)
        path = self.root / 'm.txt'
        path = path if path.exists() else self.commit(self.text)
        return V4.verify(self.lane(f'{label}-{sampled}', self.kernel, self.boot, edit), path)

    def test_the_mutants_byte_counter_below_zero_is_its_own_damage(self):
        frozen = S.run(S.lane())
        # The rehearsal's Xm-b3, then its b1: only the order of the two differs.
        for sampled, recorded in ((2**64 - 532, 2**64 - 1081), (2**64 - 1030, 2**64 - 210)):
            v = self.below_zero('Xm-b3', sampled, recorded)
            self.assertEqual(v['status'], 'decided', v['problems'])
            self.assertEqual(v['qualifying'], frozen['qualifying'])
            self.assertEqual(v['mutant_below_zero'], {'Xm-b3': dict(peak_cell_bytes=sampled, cell_bytes_peak=recorded)})

    def test_a_byte_counter_below_zero_is_a_contradiction_in_any_other_arm(self):
        # Ordered as the comparison of the two would let them pass.
        for label in ('D-b1', 'X-b2', 'P2-b4'):
            v = self.below_zero(label, 2**64 - 1030, 2**64 - 210)
            self.assertEqual(v['status'], 'invalid-contradiction', label)
            self.assertEqual(v['problems']['contradiction'], [f'{label}: cell byte counter below zero'])

    def test_the_mutants_other_checks_stay(self):
        # Readings above zero are compared as before.
        self.assertIn('Xm-b3: cell peak', self.below_zero('Xm-b3', 300001, 300000)['problems']['contradiction'])

        def harmless(r):
            if r['label'] == 'Xm-b3':
                r['retention'].update(peak_cell_bytes=2**64 - 532, cell_bytes_peak=2**64 - 1081)
                r['integrity'].update(corrupt_n=0, corrupt=[])
                r['gate_failures'].remove('integrity')
                r['integrity_failed'] = False
                r['violations'].pop(0)
        v = V4.verify(self.lane('harmless', self.kernel, self.boot, harmless), self.root / 'm.txt')
        self.assertEqual(v['status'], 'invalid-controls', v['problems'])

    def test_an_export_repeats_the_verdict_without_local_names(self):
        path, out = self.commit(self.text), self.root / 'out.tar.gz'
        raw = V4.verify(self.run, path)
        for argv in ([self.run, '--export', out], [out]):   # as the lane calls it, then as a clean checkout does
            p = sp.run([sys.executable, '-IB', HERE / 'udp_matched_cost_verify_v4.py', *argv, '--manifest', path], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0 if raw['config_qualifying'] else 1, p.stderr)
            self.assertEqual(json.loads(p.stdout)['qualifying'], raw['qualifying'])
        self.assertEqual(V4.judge(out, path), raw)
        first = out.read_bytes()
        V4.export(self.run, out)
        self.assertEqual(out.read_bytes(), first)
        with V4.tarfile.open(out) as t:
            text = {m.name: t.extractfile(m).read().decode() for m in t}
        self.assertEqual(len([n for n in text if n.startswith('series/')]), 40)
        for name, s in text.items():
            self.assertNotRegex(s, '/home/|some-guest', name)

    def test_an_export_refuses_a_local_path_it_does_not_know(self):
        rows = self.rows(self.run)
        rows[0]['log_tail'] = ['cannot open /home/someone/else']
        self.write(self.run, rows)
        with self.assertRaisesRegex(ValueError, 'local name'):
            V4.export(self.run, self.root / 'out.tar.gz')

    def test_a_changed_series_is_seen(self):
        path = self.commit(self.text)
        series = self.run / 'series/D-b1.json'
        series.write_text(series.read_text().replace('"qlen": 0', '"qlen": 1', 1))
        self.assertEqual(V4.verify(self.run, path)['status'], 'invalid-contradiction')


if __name__ == '__main__':
    unittest.main()
