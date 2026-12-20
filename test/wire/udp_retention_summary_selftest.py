"""Offline #184 accounting regressions: real CLI, disposable copies of wire receipts."""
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
    def planted(self, change, lane=1):
        source = LANES[lane]
        rows = [json.loads(line) for line in source.read_text().splitlines()]
        change(rows)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'rows.jsonl'
            path.with_name('identity.txt').write_bytes(source.with_name('identity.txt').read_bytes())
            path.write_text(''.join(json.dumps(row) + '\n' for row in rows))
            return audit(path)

    def reject(self, change, lane=1):
        result = self.planted(change, lane)
        self.assertEqual(result.returncode, 2, result.stderr or result.stdout[-200:])
        self.assertIn('INVALID', result.stderr)
        self.assertNotIn('Traceback', result.stderr)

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
