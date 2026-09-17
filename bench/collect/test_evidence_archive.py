"""Durable archive/acknowledgement seam; no host qualification evidence."""
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

from evidence_archive import Archive, ArchiveReader, StreamId, decode_frame


class ObservedDurability:
    """Injected filesystem boundary: ordering only, not power-loss proof."""
    def __init__(self):
        self.operations = []

    def file(self, fd):
        self.operations.append("file")

    def directory(self, path):
        self.operations.append("directory")


def frame(sequence=1, start=0, payload=b"startup", kind=1):
    header = struct.pack("<QQQQ", sequence, start, len(payload), kind)
    data = header + hashlib.sha256(payload).digest() + payload
    return data + bytes((-len(data)) % 8)


def checkpoint_value(path, number=1):
    with (path / "checkpoints.bin").open("rb") as source:
        source.seek((number - 1) * 4096)
        slot = source.read(4096)
    length = struct.unpack_from("<I", slot)[0]
    return json.loads(slot[4:4 + length])


def replace_checkpoint(path, value, number=1):
    raw = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()
    slot = struct.pack("<I", len(raw)) + raw + bytes(4092 - len(raw))
    with (path / "checkpoints.bin").open("r+b") as target:
        target.seek((number - 1) * 4096)
        target.write(slot)


class ArchiveTests(unittest.TestCase):
    def test_routine_append_filesystem_work_does_not_grow_with_history(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "archive"
            archive = Archive.create(path, StreamId(bytes(16), 0), max_batch_bytes=1024,
                                     durability=ObservedDurability())
            archive.append([frame()])
            def measured_append(number):
                with patch("os.open", wraps=os.open) as opened, patch("os.read", wraps=os.read) as read:
                    ack = archive.append([frame(number, (number - 1) * 72)])
                    self.assertEqual(archive.acknowledgement(), ack)
                    return opened.call_count, sum(call.args[1] for call in read.call_args_list)
            early = measured_append(2)
            for number in range(3, 65):
                archive.append([frame(number, (number - 1) * 72)])
            late = measured_append(65)
            self.assertLessEqual(late[0], early[0] + 2)
            self.assertLessEqual(late[1], early[1] + 4096)
            self.assertEqual(len(list(path.iterdir())), 3)

    def test_observable_file_changes_poison_append_and_ack_reissue(self):
        for name in ("archive.json", "data.bin", "checkpoints.bin"):
            for change in ("delete", "truncate", "replace", "mutate", "alias"):
                for operation in ("append", "acknowledgement"):
                    with self.subTest(name=name, change=change, operation=operation), tempfile.TemporaryDirectory() as root:
                        path = Path(root) / "archive"
                        archive = Archive.create(path, StreamId(bytes(16), 0), max_batch_bytes=1024,
                                                 durability=ObservedDurability())
                        archive.append([frame()])
                        target = path / name
                        original = target.read_bytes()
                        before = target.stat()
                        if change == "delete":
                            target.unlink()
                        elif change == "truncate":
                            with target.open("r+b") as out:
                                out.truncate(len(original) - 1)
                        elif change == "replace":
                            target.rename(Path(root) / "original")
                            target.write_bytes(original)
                        elif change == "mutate":
                            changed = bytearray(original)
                            changed[-1] ^= 1
                            target.write_bytes(changed)
                            # Explicit observable timestamp, independent of FS clock resolution.
                            os.utime(target, ns=(before.st_atime_ns, before.st_mtime_ns + 1000000000))
                        else:
                            os.link(target, Path(root) / "alias")
                        with self.assertRaises((ValueError, OSError)):
                            if operation == "append":
                                archive.append([frame(2, 72)])
                            else:
                                archive.acknowledgement()
                        with self.assertRaises(ValueError):
                            archive.acknowledgement()
                        with self.assertRaisesRegex(ValueError, "owner failed"):
                            archive.append([frame(2, 72)])

    def test_interrupted_and_short_os_writes_complete_before_ack(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "archive"
            archive = Archive.create(path, StreamId(bytes(16), 0), max_batch_bytes=1024,
                                     durability=ObservedDurability())
            write = os.write
            calls = 0
            def interrupted_short_write(fd, data):
                nonlocal calls
                calls += 1
                if calls % 3 == 1:
                    raise InterruptedError("injected EINTR")
                return write(fd, data[:31])
            with patch("os.write", side_effect=interrupted_short_write):
                ack = archive.append([frame()])
            self.assertGreater(calls, 3)
            self.assertEqual(archive.acknowledgement(), ack)
            self.assertEqual([v.payload for v in ArchiveReader(path).frames(through=ack)], [b"startup"])

    def test_literal_newline_in_checksum_and_checkpoint_json_is_binary_exact(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "archive"
            archive = Archive.create(path, StreamId(bytes(16), 0), max_batch_bytes=1024,
                                     durability=ObservedDurability())
            # SHA-256("8") contains literal 0A at checksum bytes 13 and 16;
            # the payload contains none. Windows text-mode write corrupts it.
            raw = frame(payload=b"8")
            self.assertIn(b"\n", raw[32:64])
            ack = archive.append([raw])
            self.assertEqual((path / "data.bin").read_bytes(), raw)
            slot = (path / "checkpoints.bin").read_bytes()
            length = struct.unpack_from("<I", slot)[0]
            self.assertEqual(slot[4 + length - 1:4 + length], b"\n")
            self.assertNotIn(b"\r", slot[4:4 + length])
            self.assertEqual([v.payload for v in ArchiveReader(path).frames(through=ack)], [b"8"])
            recovered = Archive.resume(path, acknowledged=ack, durability=ObservedDurability())
            self.assertEqual(recovered.acknowledgement(), ack)

    def test_binary_all_byte_values_survive_append_restart_and_replay(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "archive"
            archive = Archive.create(path, StreamId(bytes(range(16)), 9), max_batch_bytes=1024,
                                     durability=ObservedDurability())
            raw = frame(payload=bytes(range(256)))
            first = archive.append([raw])
            raw2 = frame(2, len(raw), payload=bytes(reversed(range(256))))
            lost = archive.append([raw2])
            self.assertEqual((path / "data.bin").read_bytes(), raw + raw2)
            recovered = Archive.resume(path, acknowledged=first, durability=ObservedDurability())
            self.assertEqual(recovered.acknowledgement(), lost)
            values = list(ArchiveReader(path).frames(through=lost))
            self.assertEqual([v.payload for v in values], [bytes(range(256)), bytes(reversed(range(256)))])

    def test_receipt_prefix_ignores_uncommitted_suffix_but_full_read_and_restart_refuse(self):
        for name, suffix in (("data.bin", frame(2, 72)), ("checkpoints.bin", b"partial")):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as root:
                path = Path(root) / "archive"
                archive = Archive.create(path, StreamId(bytes(16), 0), max_batch_bytes=1024,
                                         durability=ObservedDurability())
                ack = archive.append([frame()])
                with (path / name).open("ab") as out:
                    out.write(suffix)
                self.assertEqual(len(list(ArchiveReader(path).frames(through=ack))), 1)
                for read in (lambda: list(ArchiveReader(path).frames()),
                             lambda: Archive.resume(path, acknowledged=ack, durability=ObservedDurability())):
                    with self.assertRaisesRegex(ValueError, "incomplete archive"):
                        read()

    def test_version_two_is_rejected_and_checkpoint_offsets_are_signed(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "archive"
            archive = Archive.create(path, StreamId(bytes(16), 0), max_batch_bytes=1024,
                                     durability=ObservedDurability())
            ack = archive.append([frame()])
            with self.assertRaisesRegex(ValueError, "signed file offset"):
                list(ArchiveReader(path).frames(through=replace(ack, checkpoint=1 << 63)))
            value = checkpoint_value(path)
            value["logical_end"] = 1 << 63
            replace_checkpoint(path, value)
            with self.assertRaisesRegex(ValueError, "signed file offset"):
                list(ArchiveReader(path).frames())
            manifest = path / "archive.json"
            value = json.loads(manifest.read_bytes())
            value["version"] = 2
            manifest.write_text(json.dumps(value), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "archive version"):
                ArchiveReader(path)

    def test_checkpoint_slot_padding_and_length_are_checked(self):
        for offset, changed in ((0, bytes(4)), (0, struct.pack("<I", 4093)), (4095, b"x")):
            with self.subTest(offset=offset, changed=changed), tempfile.TemporaryDirectory() as root:
                path = Path(root) / "archive"
                archive = Archive.create(path, StreamId(bytes(16), 0), max_batch_bytes=1024,
                                         durability=ObservedDurability())
                archive.append([frame()])
                with (path / "checkpoints.bin").open("r+b") as out:
                    out.seek(offset)
                    out.write(changed)
                with self.assertRaisesRegex(ValueError, "checkpoint slot"):
                    next(ArchiveReader(path).frames())

    def test_acknowledged_prefix_can_be_replayed_without_source_storage(self):
        with tempfile.TemporaryDirectory() as root:
            durability = ObservedDurability()
            path = Path(root) / "archive"
            stream = StreamId(bytes(range(16)), 0)
            archive = Archive.create(path, stream, max_batch_bytes=1024,
                                     durability=durability)
            raw = frame()
            ack = archive.append([raw])
            self.assertEqual((ack.sequence, ack.logical_end), (1, 72))
            self.assertEqual(ack.stream, stream)
            self.assertEqual(durability.operations[-3:], ["file", "file", "directory"])
            del raw
            retained = list(ArchiveReader(path).frames())
            self.assertEqual(len(retained), 1)
            self.assertEqual(retained[0].payload, b"startup")
            self.assertEqual(retained[0].sequence, 1)
            self.assertEqual(retained[0].source.segment, 1)
            self.assertEqual(retained[0].source.offset, 0)
            self.assertEqual(retained[0].source.archive_id, ack.archive_id)

    def test_missing_middle_checkpoint_cannot_turn_a_suffix_into_clean_end(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "archive"
            archive = Archive.create(path, StreamId(bytes(16), 0), max_batch_bytes=1024,
                                     durability=ObservedDurability())
            archive.append([frame()])
            archive.append([frame(2, 72)])
            archive.append([frame(3, 144)])
            with (path / "checkpoints.bin").open("r+b") as target:
                target.seek(4096)
                target.write(bytes(4096))
            with self.assertRaisesRegex(ValueError, "checkpoint slot"):
                list(ArchiveReader(path).frames())

    def test_receipt_binds_exact_prefix_and_detects_deleted_tail(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "archive"
            archive = Archive.create(path, StreamId(bytes(16), 0), max_batch_bytes=1024,
                                     durability=ObservedDurability())
            first = archive.append([frame()])
            second = archive.append([frame(2, 72)])
            self.assertEqual(len(list(ArchiveReader(path).frames(through=first))), 1)
            with (path / "checkpoints.bin").open("r+b") as target:
                target.truncate(4096)
            with (path / "data.bin").open("r+b") as target:
                target.truncate(72)
            with self.assertRaisesRegex(ValueError, "receipt prefix missing"):
                list(ArchiveReader(path).frames(through=second))

    def test_metadata_is_bounded_before_json_parsing(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "archive"
            Archive.create(path, StreamId(bytes(16), 0), max_batch_bytes=1024,
                           durability=ObservedDurability())
            manifest = path / "archive.json"
            with manifest.open("ab") as out:
                out.write(b" " * 4096)
            with self.assertRaisesRegex(ValueError, "file bound"):
                ArchiveReader(path)

    def test_each_durability_failure_prevents_ack_and_poisons_owner(self):
        class FailingDurability(ObservedDurability):
            remaining = None

            def step(self, operation):
                self.operations.append(operation)
                if self.remaining is not None:
                    self.remaining -= 1
                    if self.remaining == 0:
                        raise OSError("injected durability failure")

            def file(self, fd):
                self.step("file")

            def directory(self, path):
                self.step("directory")

        for failure in (1, 2, 3):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as root:
                durability = FailingDurability()
                archive = Archive.create(Path(root) / "archive", StreamId(bytes(16), 0),
                                         max_batch_bytes=1024, durability=durability)
                durability.remaining = failure
                with self.assertRaisesRegex(OSError, "injected"):
                    archive.append([frame()])
                with self.assertRaisesRegex(ValueError, "owner failed"):
                    archive.append([frame()])

    def test_receipt_cannot_bind_foreign_identity_or_different_extent(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "archive"
            archive = Archive.create(path, StreamId(bytes(16), 0), max_batch_bytes=1024,
                                     durability=ObservedDurability())
            ack = archive.append([frame()])
            mutations = (dict(stream=StreamId(bytes(16), 1)), dict(archive_id="f" * 32),
                         dict(sequence=2), dict(logical_end=80), dict(checkpoint_hash="f" * 64))
            for change in mutations:
                with self.subTest(change=change), self.assertRaises(ValueError):
                    list(ArchiveReader(path).frames(through=replace(ack, **change)))

    def test_frame_schema_checksum_padding_and_bounds(self):
        raw = frame()
        for at in (8, 16, 24, 32, 64, 71):
            changed = bytearray(raw)
            changed[at] ^= 255
            with self.subTest(at=at), self.assertRaises(ValueError):
                decode_frame(bytes(changed))
        with self.assertRaises(ValueError):
            decode_frame(frame(sequence=0))
        for kind, size in ((3, 120), (4, 2049), (1, 16385)):
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                decode_frame(frame(payload=b"x" * size, kind=kind))
        for size in range(len(raw)):
            with self.subTest(truncation=size), self.assertRaises(ValueError):
                decode_frame(raw[:size])
        with self.assertRaises(ValueError):
            decode_frame(raw + bytes(8))
        with self.assertRaises(ValueError):
            decode_frame(frame(start=(1 << 64) - 8))

    def test_empty_discontinuous_or_over_budget_batch_cannot_be_acknowledged(self):
        cases = ([], [frame(sequence=2)], [frame(start=8)], [frame(), frame(2, 72)])
        for rows in cases:
            with self.subTest(rows=rows), tempfile.TemporaryDirectory() as root:
                archive = Archive.create(Path(root) / "archive", StreamId(bytes(16), 0),
                                         max_batch_bytes=72, durability=ObservedDurability())
                with self.assertRaises(ValueError):
                    archive.append(rows)
                with self.assertRaisesRegex(ValueError, "owner failed"):
                    archive.append([frame()])

    def test_long_history_is_iterated_with_stable_logical_and_archive_identity(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "archive"
            archive = Archive.create(path, StreamId(bytes(16), 7), max_batch_bytes=144,
                                     durability=ObservedDurability())
            for n in range(1, 202, 2):
                ack = archive.append([frame(n, (n - 1) * 72), frame(n + 1, n * 72)])
            count = 0
            for value in ArchiveReader(path).frames(through=ack):
                count += 1
                self.assertEqual(value.sequence, count)
                self.assertEqual(value.logical_start, (count - 1) * 72)
                self.assertEqual(value.source.segment, (count + 1) // 2)
                self.assertEqual(value.source.offset, ((count - 1) % 2) * 72)
                self.assertEqual(value.source.stream.worker, 7)
            self.assertEqual(count, 202)

    def test_manifest_does_not_admit_untyped_or_unbound_identity(self):
        mutations = (lambda m: m.update(archive_id="not-an-archive-id"),
                     lambda m: m["stream"].update(extra="ignored"),
                     lambda m: m["stream"].update(run_id="AA" * 16),
                     lambda m: m.update(max_batch_bytes=65))
        for mutate in mutations:
            with self.subTest(mutate=mutate), tempfile.TemporaryDirectory() as root:
                path = Path(root) / "archive"
                Archive.create(path, StreamId(bytes(16), 0), max_batch_bytes=1024,
                               durability=ObservedDurability())
                manifest = path / "archive.json"
                value = json.loads(manifest.read_bytes())
                mutate(value)
                manifest.write_text(json.dumps(value), encoding="utf-8")
                with self.assertRaises(ValueError):
                    ArchiveReader(path)

    def test_replaced_archive_directory_never_receives_an_ack(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "archive"
            archive = Archive.create(path, StreamId(bytes(16), 0), max_batch_bytes=1024,
                                     durability=ObservedDurability())
            path.rename(Path(root) / "original")
            path.mkdir()
            with self.assertRaisesRegex(ValueError, "archive identity changed"):
                archive.append([frame()])

    def test_checkpoint_exact_integer_types_cannot_alias_booleans(self):
        mutations = (lambda c: c.update(number=True), lambda c: c.update(first_sequence=True),
                     lambda c: c.update(sequence=True), lambda c: c.update(logical_start=False),
                     lambda c: c["stream"].update(worker=False))
        for mutate in mutations:
            with self.subTest(mutate=mutate), tempfile.TemporaryDirectory() as root:
                path = Path(root) / "archive"
                archive = Archive.create(path, StreamId(bytes(16), 0), max_batch_bytes=1024,
                                         durability=ObservedDurability())
                archive.append([frame()])
                value = checkpoint_value(path)
                mutate(value)
                replace_checkpoint(path, value)
                with self.assertRaises(ValueError):
                    list(ArchiveReader(path).frames())

    def test_owner_restart_revalidates_and_resyncs_before_reissuing_ack(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "archive"
            stream = StreamId(bytes(16), 0)
            archive = Archive.create(path, stream, max_batch_bytes=1024,
                                     durability=ObservedDurability())
            first = archive.append([frame()])
            # The second checkpoint survived but its ACK did not reach producer.
            lost = archive.append([frame(2, 72)])
            durability = ObservedDurability()
            recovered = Archive.resume(path, acknowledged=first, durability=durability)
            self.assertEqual(recovered.acknowledgement(), lost)
            self.assertEqual(durability.operations, ["file", "file", "file", "directory", "directory"])
            final = recovered.append([frame(3, 144)])
            self.assertEqual(final.sequence, 3)
            self.assertEqual(len(list(ArchiveReader(path).frames(through=final))), 3)

    def test_contradictory_checkpoint_is_rejected_before_yielding_its_batch(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "archive"
            archive = Archive.create(path, StreamId(bytes(16), 0), max_batch_bytes=1024,
                                     durability=ObservedDurability())
            archive.append([frame()])
            value = checkpoint_value(path)
            value["sequence"] = 2
            replace_checkpoint(path, value)
            with self.assertRaisesRegex(ValueError, "checkpoint extent"):
                next(ArchiveReader(path).frames())

    def test_actual_durability_adapter_never_substitutes_windows_for_linux(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "archive"
            if sys.platform == "win32":
                with self.assertRaisesRegex(OSError, "requires Linux execution"):
                    Archive.create(path, StreamId(bytes(16), 0), max_batch_bytes=1024)
            else:
                archive = Archive.create(path, StreamId(bytes(16), 0), max_batch_bytes=1024)
                ack = archive.append([frame()])
                self.assertEqual(len(list(ArchiveReader(path).frames(through=ack))), 1)

    def test_restart_refuses_indeterminate_tail_and_durability_failure(self):
        class RefusedDurability(ObservedDurability):
            def file(self, fd):
                raise OSError("resync refused")

        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "archive"
            archive = Archive.create(path, StreamId(bytes(16), 0), max_batch_bytes=1024,
                                     durability=ObservedDurability())
            ack = archive.append([frame()])
            with self.assertRaisesRegex(OSError, "resync refused"):
                Archive.resume(path, acknowledged=ack, durability=RefusedDurability())
            # A durable segment without its checkpoint is NOT silently repaired.
            with (path / "data.bin").open("ab") as target:
                target.write(frame(2, 72))
            with self.assertRaisesRegex(ValueError, "incomplete archive"):
                Archive.resume(path, acknowledged=ack, durability=ObservedDurability())

    def test_segment_hash_binds_header_not_just_payload_checksum(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "archive"
            archive = Archive.create(path, StreamId(bytes(16), 0), max_batch_bytes=1024,
                                     durability=ObservedDurability())
            archive.append([frame()])
            segment = path / "data.bin"
            changed = bytearray(segment.read_bytes())
            changed[24] = 2  # another structurally valid kind, unchanged payload hash
            segment.write_bytes(changed)
            with self.assertRaisesRegex(ValueError, "segment integrity"):
                list(ArchiveReader(path).frames())

    def test_checkpoint_chain_cannot_be_spliced_or_reordered(self):
        for field, wrong in (("previous", "f" * 64), ("number", 3),
                             ("first_sequence", 1), ("logical_start", 0),
                             ("archive_id", "f" * 32)):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as root:
                path = Path(root) / "archive"
                archive = Archive.create(path, StreamId(bytes(16), 0), max_batch_bytes=1024,
                                         durability=ObservedDurability())
                archive.append([frame()])
                archive.append([frame(2, 72)])
                value = checkpoint_value(path, 2)
                value[field] = wrong
                replace_checkpoint(path, value, 2)
                with self.assertRaisesRegex(ValueError, "checkpoint chain"):
                    list(ArchiveReader(path).frames())

    def test_archive_creation_never_overwrites_an_existing_attempt(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "archive"
            archive = Archive.create(path, StreamId(bytes(16), 0), max_batch_bytes=1024,
                                     durability=ObservedDurability())
            ack = archive.append([frame()])
            with self.assertRaises(FileExistsError):
                Archive.create(path, StreamId(bytes(16), 1), max_batch_bytes=1024,
                               durability=ObservedDurability())
            self.assertEqual(len(list(ArchiveReader(path).frames(through=ack))), 1)

    def test_aliased_archive_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "archive"
            archive = Archive.create(path, StreamId(bytes(16), 0), max_batch_bytes=1024,
                                     durability=ObservedDurability())
            archive.append([frame()])
            os.link(path / "data.bin", Path(root) / "alias")
            with self.assertRaisesRegex(ValueError, "single-link"):
                list(ArchiveReader(path).frames())

    def test_restart_requires_producer_ack_anchor(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "archive"
            archive = Archive.create(path, StreamId(bytes(16), 0), max_batch_bytes=1024,
                                     durability=ObservedDurability())
            archive.append([frame()])
            with self.assertRaisesRegex(ValueError, "producer acknowledgement required"):
                Archive.resume(path, acknowledged=None, durability=ObservedDurability())

    def test_reader_error_retracts_the_last_structural_receipt(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "archive"
            archive = Archive.create(path, StreamId(bytes(16), 0), max_batch_bytes=1024,
                                     durability=ObservedDurability())
            archive.append([frame()])
            reader = ArchiveReader(path)
            frames = reader.frames()
            next(frames)
            (path / "archive.json").write_bytes(b"lost manifest")
            with self.assertRaises(ValueError):
                list(frames)
            self.assertIsNone(reader.last_ack)

    def test_lost_acknowledged_data_prevents_later_cumulative_ack(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "archive"
            archive = Archive.create(path, StreamId(bytes(16), 0), max_batch_bytes=1024,
                                     durability=ObservedDurability())
            archive.append([frame()])
            (path / "data.bin").unlink()
            with self.assertRaises((ValueError, OSError)):
                archive.append([frame(2, 72)])
            self.assertTrue(archive.failed)


if __name__ == "__main__":
    unittest.main()
