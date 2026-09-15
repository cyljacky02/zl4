"""Shared literal wire contract, paired with the Zig producer golden test."""
import json
from pathlib import Path
import unittest

from evidence_codec import decode

FIELDS = "snapshot_id limit_read opcode payload_bytes whole_chain_bytes refs zc_pending zc_failed connection generation direction slot user_data target_user_data cause_sequence result cqe_flags buffer_id ownership partial_prefix_bytes pin_count zc_pin intake".split()
FIXTURES = json.loads((Path(__file__).parent / "fixtures/evidence_codec_v1.json").read_text(encoding="utf-8"))


class CodecTests(unittest.TestCase):
    def test_shared_literal_goldens(self):
        for fixture in FIXTURES:
            with self.subTest(fixture=fixture["name"]):
                expected = dict(fixture["record"])
                expected["event"] = dict.fromkeys(FIELDS) | expected["event"]
                actual = decode(bytes.fromhex(fixture["hex"]))
                self.assertEqual(actual, expected)
                self.assert_exact_types(actual, expected)

    def assert_exact_types(self, actual, expected):
        self.assertIs(type(actual), type(expected))
        if isinstance(expected, dict):
            for key in expected:
                self.assert_exact_types(actual[key], expected[key])

    def test_goldens_cover_each_kind_enum_and_optional_field_independently(self):
        names = [fixture["name"] for fixture in FIXTURES]
        self.assertEqual(len(names), len(set(names)))
        kinds = [f for f in FIXTURES if f["name"].startswith("kind_")]
        self.assertEqual(len({f["record"]["event"]["kind"] for f in kinds}), 27)
        for field, count in (("opcode", 4), ("ownership", 4)):
            rows = [f for f in FIXTURES if f["name"].startswith(field + "_")]
            self.assertEqual(len({f["record"]["event"][field] for f in rows}), count)
        fields = [f for f in FIXTURES if f["name"].startswith("field_")]
        self.assertEqual({f["name"][6:] for f in fields}, set(FIELDS))
        for fixture in fields:
            self.assertEqual(set(fixture["record"]["event"]), {"kind", fixture["name"][6:]})

    def test_sizes_and_every_truncation(self):
        sizes = {"minimal": 18, "zero_time": 26, "unknown_limit": 19,
                 "failed_limit": 21, "full": 119, "census": 31,
                 "infinity_soft_zero_hard": 35}
        self.assertEqual(len(FIXTURES), 66)
        self.assertEqual([fixture["name"] for fixture in FIXTURES[:7]], list(sizes))
        for fixture in FIXTURES:
            payload = bytes.fromhex(fixture["hex"])
            if fixture["name"] in sizes:
                self.assertEqual(len(payload), sizes[fixture["name"]])
            self.assertTrue(18 <= len(payload) <= 119)
            for cut in range(len(payload)):
                with self.subTest(name=fixture["name"], cut=cut):
                    with self.assertRaises(ValueError):
                        decode(payload[:cut])

    def test_every_trailing_byte(self):
        for fixture in FIXTURES:
            payload = bytes.fromhex(fixture["hex"])
            for suffix in range(256):
                with self.assertRaises(ValueError):
                    decode(payload + bytes([suffix]))

    def test_reserved_bits(self):
        payload = bytes.fromhex(FIXTURES[0]["hex"])
        for bit in range(23, 31):
            with self.assertRaises(ValueError):
                decode(payload[:2] + (1 << bit).to_bytes(4, "little") + payload[6:])

    def test_all_illegal_discriminants(self):
        base = bytes.fromhex(FIXTURES[0]["hex"])
        for code in range(256):
            if code != 1:
                with self.assertRaises(ValueError):
                    decode(bytes([code]) + base[1:])
            if code >= 27:
                with self.assertRaises(ValueError):
                    decode(base[:1] + bytes([code]) + base[2:])
        for bit, first_bad, prefix in ((1, 3, b""), (2, 4, b""),
                                      (10, 2, b""), (18, 4, b""), (22, 2, bytes(12))):
            header = base[:2] + (1 << bit).to_bytes(4, "little") + base[6:]
            for code in range(first_bad, 256):
                with self.subTest(bit=bit, code=code):
                    with self.assertRaises(ValueError):
                        decode(header + prefix + bytes([code]))

    def test_accepts_bytes_only(self):
        for value in (None, "", 18, 1.0, [], bytearray(18), memoryview(bytes(18))):
            with self.assertRaises(TypeError):
                decode(value)

    def test_representable_failure_zero_is_not_semantically_rejected(self):
        base = bytes.fromhex(FIXTURES[0]["hex"])
        payload = base[:2] + (2).to_bytes(4, "little") + base[6:] + b"\x01\x00\x00"
        self.assertEqual(decode(payload)["event"]["limit_read"], dict(soft=None, hard=None, errno=0))


if __name__ == "__main__":
    unittest.main()
