"""Producer-valid terminal export; portable filesystem/lease correctness only."""
import json
import os
import stat
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import attempt


def published(root, cause=None, *, terminalize=True):
    root.mkdir()
    archive = SimpleNamespace(root=root, save=lambda name, data: (root / name).write_bytes(data),
                              os=SimpleNamespace(replace=os.replace))
    context = attempt.initialize(SimpleNamespace(attempt_id='fixture/row/1'))
    attempt.persist_envelope(archive, context)
    archive.save('payload', b'producer bytes\x00\xff')
    context.record['child_reconciled'] = True
    if cause is not None:
        context.fail(RuntimeError('observed negative'), 'fixture', cause)
    if terminalize:
        attempt.finalize(archive, context, [])
    return archive, context


class SnapshotTests(unittest.TestCase):
    def test_existing_destination_is_never_changed_or_cleaned(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source, destination = root / 'source', root / 'retained'
            published(source)
            destination.mkdir()
            (destination / 'keep').write_bytes(b'existing evidence')
            with self.assertRaises(FileExistsError):
                attempt.export_snapshot(source, destination)
            self.assertEqual([p.name for p in destination.iterdir()], ['keep'])
            self.assertEqual((destination / 'keep').read_bytes(), b'existing evidence')

    def test_export_rejects_in_place_source_mutation_between_passes(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source, destination = root / 'source', root / 'retained'
            published(source)
            original_open = os.open
            changed = []
            def opening(path, *args, **kwargs):
                if Path(path) == source / 'payload' and destination.exists() and not changed:
                    (source / 'payload').write_bytes(b'changed payload!')
                    changed.append(True)
                return original_open(path, *args, **kwargs)
            with patch.object(os, 'open', opening), self.assertRaises(ValueError):
                attempt.export_snapshot(source, destination)
            self.assertEqual(changed, [True])
            self.assertTrue(destination.exists())

    def test_export_refuses_held_lease_even_after_pending_removal_at_final_sync(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source, destination = root / 'source', root / 'retained'
            archive, context = published(source, terminalize=False)
            observed = []
            original_sync = attempt.sync_directory
            def sync(path):
                if (source / 'terminal.json').exists() and not (source / 'terminal.pending').exists():
                    with self.assertRaises(OSError):
                        attempt.export_snapshot(source, destination)
                    self.assertEqual(attempt.read_terminal(source)['status'], 'incomplete')
                    self.assertFalse(destination.exists())
                    observed.append(True)
                original_sync(path)
            with patch.object(attempt, 'sync_directory', sync):
                attempt.finalize(archive, context, [])
            self.assertEqual(observed, [True])
            attempt.export_snapshot(source, destination)

    def test_export_rejects_absent_authority_pending_and_tampered_documents(self):
        for defect in ('terminal.lock', 'terminal.json', 'attempt-material.json',
                       'pending', 'payload', 'material-hash', 'terminal-classification', 'extra'):
            with self.subTest(defect=defect), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                source = root / 'source'
                published(source)
                if defect in ('terminal.lock', 'terminal.json', 'attempt-material.json'):
                    (source / defect).unlink()
                elif defect == 'pending':
                    (source / 'terminal.pending').write_bytes(b'pending')
                elif defect == 'material-hash':
                    (source / 'attempt-material.json').write_bytes(b'{}')
                elif defect == 'terminal-classification':
                    path = source / 'terminal.json'
                    terminal = json.loads(path.read_bytes())
                    terminal['status'] = 'pass'
                    path.write_text(json.dumps(terminal))
                else:
                    (source / defect).write_bytes(b'tampered')
                with self.assertRaises((OSError, ValueError, KeyError)):
                    attempt.export_snapshot(source, root / 'retained')
                self.assertFalse((root / 'retained').exists())

    def test_export_hashes_retained_bytes_not_just_the_input_chunks(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source, destination = root / 'source', root / 'retained'
            published(source)
            original_sync = os.fsync
            changed = []
            def sync(fd):
                result = original_sync(fd)
                path = destination / 'payload'
                if path.exists() and not changed:
                    path.write_bytes(b'corrupted retained bytes')
                    changed.append(True)
                return result
            with patch.object(os, 'fsync', sync), self.assertRaises(ValueError):
                attempt.export_snapshot(source, destination)
            self.assertEqual(changed, [True])
            self.assertEqual((destination / 'payload').read_bytes(), b'corrupted retained bytes')

    def test_export_detects_membership_change_after_copy_begins(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source, destination = root / 'source', root / 'retained'
            published(source)
            original_sync = os.fsync
            changed = []
            def sync(fd):
                if (destination / 'payload').exists() and not changed:
                    (source / 'unbound-new-file').write_bytes(b'new')
                    changed.append(True)
                return original_sync(fd)
            with patch.object(os, 'fsync', sync), self.assertRaises(ValueError):
                attempt.export_snapshot(source, destination)
            self.assertEqual(changed, [True])
            self.assertTrue((destination / 'payload').exists())

    def test_export_binds_lock_identity_before_and_after_open(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / 'source'
            published(source)
            original_open = os.open
            replaced = []
            def opening(path, *args, **kwargs):
                if Path(path) == source / 'terminal.lock' and not replaced:
                    replacement = root / 'replacement'
                    replacement.write_bytes(b'')
                    os.replace(replacement, path)
                    replaced.append(True)
                return original_open(path, *args, **kwargs)
            with patch.object(os, 'open', opening), self.assertRaises(ValueError):
                attempt.export_snapshot(source, root / 'retained')
            self.assertEqual(replaced, [True])
            self.assertFalse((root / 'retained').exists())

    def test_source_replacement_during_copy_fails_and_keeps_partial_output(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source, destination = root / 'source', root / 'retained'
            published(source)
            original_open = os.open
            replaced = []
            def opening(path, *args, **kwargs):
                if Path(path) == source / 'payload' and destination.exists() and not replaced:
                    replacement = root / 'replacement'
                    replacement.write_bytes(b'producer bytes\x00\xff')
                    os.replace(replacement, source / 'payload')
                    replaced.append(True)
                return original_open(path, *args, **kwargs)
            with patch.object(os, 'open', opening), self.assertRaises((OSError, ValueError)):
                attempt.export_snapshot(source, destination)
            self.assertTrue(replaced)
            self.assertTrue(destination.exists())
            with self.assertRaises((OSError, ValueError)):
                attempt.export_snapshot(source, destination)

    def test_export_refuses_symlink_evidence_and_symlink_root(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / 'source'
            published(source)
            alias = root / 'alias'
            try:
                alias.symlink_to(source, target_is_directory=True)
            except OSError as exc:
                self.skipTest('host cannot create symlinks: ' + str(exc))
            with self.assertRaises(ValueError):
                attempt.export_snapshot(alias, root / 'out-root')
            (source / 'payload').rename(root / 'payload')
            (source / 'payload').symlink_to(root / 'payload')
            with self.assertRaises(ValueError):
                attempt.export_snapshot(source, root / 'out-file')
            self.assertFalse((root / 'out-file').exists())

    def test_export_refuses_fifo_metadata_without_opening_it(self):
        # Portable filesystem seam: Windows has no mkfifo. The regular-file
        # check must reject this OS observation before attempting an open.
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / 'source'
            published(source)
            original_stat, original_open = Path.lstat, os.open
            def info(path, *args, **kwargs):
                result = original_stat(path, *args, **kwargs)
                if path == source / 'payload':
                    return SimpleNamespace(st_mode=stat.S_IFIFO, st_nlink=1)
                return result
            def opening(path, *args, **kwargs):
                self.assertNotEqual(Path(path), source / 'payload', 'FIFO opened')
                return original_open(path, *args, **kwargs)
            with patch.object(Path, 'lstat', info), patch.object(os, 'open', opening):
                with self.assertRaises(ValueError):
                    attempt.export_snapshot(source, root / 'retained')

    def test_export_rejects_root_replacement_at_lock_open(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / 'source'
            published(source)
            original_open = os.open
            replaced = []
            def opening(path, *args, **kwargs):
                if Path(path) == source / 'terminal.lock' and not replaced:
                    source.rename(root / 'old')
                    source.mkdir()
                    # Keep the original lock inode; root binding must still fail.
                    (root / 'old' / 'terminal.lock').rename(source / 'terminal.lock')
                    replaced.append(True)
                return original_open(path, *args, **kwargs)
            with patch.object(os, 'open', opening), self.assertRaises(ValueError):
                attempt.export_snapshot(source, root / 'retained')
            self.assertEqual(replaced, [True])
            self.assertFalse((root / 'retained').exists())

    def test_export_rejects_hardlinked_evidence_before_creating_output(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / 'source'
            published(source)
            os.link(source / 'payload', root / 'alias')
            with self.assertRaises((OSError, ValueError)):
                attempt.export_snapshot(source, root / 'retained')
            self.assertFalse((root / 'retained').exists())

    def test_export_copies_terminalized_negative_without_claiming_success(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / 'source'
            published(source, attempt.CauseKind.GATE)
            terminal = attempt.read_terminal(source)
            self.assertEqual(terminal['status'], 'failed')
            copied = attempt.export_snapshot(source, root / 'retained')
            self.assertEqual(copied, ['attempt-envelope.json', 'attempt-material.json', 'payload', 'terminal.json'])
            for name in copied:
                self.assertEqual((root / 'retained' / name).read_bytes(), (source / name).read_bytes())
            self.assertFalse((root / 'retained' / 'terminal.lock').exists())


if __name__ == '__main__':
    unittest.main()
