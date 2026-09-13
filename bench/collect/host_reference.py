#!/usr/bin/env python3
"""Create and verify an independently authenticated host user-namespace reference.

The reference is supplied by a trusted host-side source. This module never
reads /proc, asks NS_GET_PARENT, checks liveness, or derives a capability or
security-hook result. The signature binds the complete reference payload.
"""
import argparse
import hashlib
import hmac
import json
from pathlib import Path

SCHEMA = "zl4-host-initial-user-namespace-reference"
VERSION = 1


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode("utf-8")


def _payload(reference):
    if not isinstance(reference, dict):
        raise ValueError("reference must be an object")
    required = ("device_major_minor", "inode", "provenance")
    if any(key not in reference for key in required):
        raise ValueError("reference requires device_major_minor, inode, and provenance")
    device = reference["device_major_minor"]
    if (not isinstance(device, list) or len(device) != 2 or
            any(type(value) is not int or value < 0 for value in device)):
        raise ValueError("device_major_minor must contain two nonnegative integers")
    if type(reference["inode"]) is not int or reference["inode"] < 0:
        raise ValueError("inode must be a nonnegative integer")
    if not isinstance(reference["provenance"], dict) or not reference["provenance"]:
        raise ValueError("independent provenance is required")
    if any(key in reference for key in ("authenticated", "initial", "is_host", "capability", "security_hook")):
        raise ValueError("reference must not contain inferred assessment fields")
    return {"schema": SCHEMA, "version": VERSION, "reference": reference}


class HmacSigner:
    """Concrete trusted verifier adapter; key provisioning is external."""
    def __init__(self, key):
        if not isinstance(key, bytes) or len(key) < 16:
            raise ValueError("authentication key must be at least 16 bytes")
        self.key = key

    def sign(self, message):
        return hmac.new(self.key, message, hashlib.sha256).hexdigest()

    def verify(self, message, signature):
        return (isinstance(signature, str) and
                hmac.compare_digest(self.sign(message), signature))


def create(reference, signer):
    payload = _payload(reference)
    signature = signer.sign(_canonical(payload))
    if not isinstance(signature, str) or not signature:
        raise ValueError("trusted signer returned no signature")
    return dict(payload, signature=signature, binding="hmac-sha256")


def verify(artifact, verifier):
    try:
        if not isinstance(artifact, dict) or artifact.get("schema") != SCHEMA or artifact.get("version") != VERSION:
            return None
        signature = artifact.get("signature")
        binding = artifact.get("binding")
        payload = _payload(artifact.get("reference"))
        if binding != "hmac-sha256" or not verifier.verify(_canonical(payload), signature):
            return None
        return payload["reference"]
    except (TypeError, ValueError, KeyError):
        return None


def load_verified(path, verifier):
    try:
        with Path(path).open(encoding="utf-8") as stream:
            return verify(json.load(stream), verifier)
    except (OSError, ValueError, json.JSONDecodeError):
        return None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path,
                        help="trusted host-produced JSON reference payload")
    parser.add_argument("--key", required=True, type=Path,
                        help="external signing key, never written to the artifact")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        reference = json.loads(args.input.read_text(encoding="utf-8"))
        artifact = create(reference, HmacSigner(args.key.read_bytes()))
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(artifact, stream, sort_keys=True, indent=2)
            stream.write("\n")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
