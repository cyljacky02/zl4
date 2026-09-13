import copy
import json
import tempfile
import unittest
from pathlib import Path
from host_reference import HmacSigner, create, verify, load_verified


class HostReferenceTests(unittest.TestCase):
    def setUp(self):
        self.signer = HmacSigner(b"0123456789abcdef")
        self.reference = {"device_major_minor": [1, 3], "inode": 8,
                          "provenance": {"source": "trusted-host", "method": "host-attestation-v1"}}

    def test_round_trip_and_exact_binding(self):
        artifact = create(self.reference, self.signer)
        self.assertEqual(verify(artifact, self.signer), self.reference)
        changed = copy.deepcopy(artifact)
        changed["reference"]["inode"] = 9
        self.assertIsNone(verify(changed, self.signer))

    def test_wrong_key_and_malformed_artifact_fail_closed(self):
        artifact = create(self.reference, self.signer)
        self.assertIsNone(verify(artifact, HmacSigner(b"fedcba9876543210")))
        self.assertIsNone(verify({"schema": artifact["schema"], "version": 1}, self.signer))

    def test_inferred_assessment_fields_are_rejected(self):
        reference = copy.deepcopy(self.reference)
        reference["authenticated"] = True
        with self.assertRaises(ValueError):
            create(reference, self.signer)

    def test_load_verified_uses_injected_key(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "reference.json"
            path.write_text(json.dumps(create(self.reference, self.signer)), encoding="utf-8")
            self.assertEqual(load_verified(path, self.signer), self.reference)
            self.assertIsNone(load_verified(path, HmacSigner(b"fedcba9876543210")))


if __name__ == "__main__":
    unittest.main()
