#!/usr/bin/env python3
"""Versioned HOST-SUPPLIED operator attestation, not host self-authentication.

The operator selects and provisions the verifier/key OUTSIDE this artifact and
reviews its topology evidence. Signing authenticates claims, not their truth.
No capability bypass or security-hook result is inferred. Verification requires
an independently retained binding, a fresh collection challenge (at least 128
random bits), and a same-boot MONOTONIC time. Re-analysis of the same collection
is intentionally idempotent; challenge uniqueness/persistence across captures
is the caller's responsibility, not an artifact declaration or replay cache.
"""
import argparse
import copy
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import threading
import time

SCHEMA = "zl4-host-initial-user-namespace-reference"
VERSION = 2
MAX_VALIDITY_NS = 120_000_000_000


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("utf-8")


def _keys(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys.split()):
        raise ValueError("missing or unknown fields: " + keys)


def _text(value):
    if not isinstance(value, str) or not value.strip() or len(value) > 16384:
        raise ValueError("nonempty bounded evidence text required")


def _number(value, minimum=0):
    if type(value) is not int or value < minimum:
        raise ValueError("exact nonnegative integer required")


def _namespace(value):
    _keys(value, "device inode")
    _number(value["device"])
    _number(value["inode"], 1)


def _identity(value):
    _keys(value, "boot_id procfs_ns tgid tid start_ticks")
    _text(value["boot_id"])
    _namespace(value["procfs_ns"])
    for key in ("tgid", "tid", "start_ticks"):
        _number(value[key], 1)


def validate_binding(binding):
    _keys(binding, "boot_id run_id attempt_id challenge collector subject")
    for key in ("boot_id", "run_id", "attempt_id"):
        _text(binding[key])
    if not isinstance(binding["challenge"], str) or not re.fullmatch(r"[0-9a-f]{32,128}", binding["challenge"]):
        raise ValueError("fresh externally generated challenge required")
    _identity(binding["subject"])
    collector = binding["collector"]
    _keys(collector, "identity user_ns pid_ns mount_ns")
    _identity(collector["identity"])
    for key in ("user_ns", "pid_ns", "mount_ns"):
        _namespace(collector[key])
    if (binding["boot_id"] != binding["subject"]["boot_id"] or
            binding["boot_id"] != collector["identity"]["boot_id"] or
            binding["subject"]["procfs_ns"] != collector["identity"]["procfs_ns"]):
        raise ValueError("collector and subject boot/procfs binding disagree")


def _payload(reference):
    _keys(reference, "device_major_minor inode binding validity observation provenance")
    device = reference["device_major_minor"]
    if not isinstance(device, list) or len(device) != 2:
        raise ValueError("device_major_minor requires two integers")
    for value in device:
        _number(value)
    _number(reference["inode"], 1)
    validate_binding(reference["binding"])
    validity = reference["validity"]
    _keys(validity, "begin_ns end_ns")
    for value in validity.values():
        _number(value)
    if not 0 < validity["end_ns"] - validity["begin_ns"] <= MAX_VALIDITY_NS:
        raise ValueError("validity must be bounded to at most 120 seconds")
    observation = reference["observation"]
    _keys(observation, "begin_ns end_ns reference_source collector_topology target_topology")
    for key in ("begin_ns", "end_ns"):
        _number(observation[key])
    if not validity["begin_ns"] <= observation["begin_ns"] <= observation["end_ns"] < validity["end_ns"]:
        raise ValueError("observation outside validity")
    # These are retained evidence narratives/records, never 'is_host: true'.
    # Only an external operator can attest that they identify init_user_ns.
    for key in ("reference_source", "collector_topology", "target_topology"):
        _text(observation[key])
    provenance = reference["provenance"]
    _keys(provenance, "operator_id host_id topology_source topology_sha256 initial_namespace_basis wrapper_audit")
    for value in provenance.values():
        _text(value)
    if not re.fullmatch(r"[0-9a-f]{64}", provenance["topology_sha256"]):
        raise ValueError("retained topology artifact SHA256 required (not authentication)")
    return {"schema": SCHEMA, "version": VERSION, "reference": copy.deepcopy(reference)}


def reference_matches(reference, expected_binding, now_ns):
    """Structural/context check only; MUST be preceded by trusted verification."""
    try:
        _payload(reference)
        validate_binding(expected_binding)
        _number(now_ns)
        return (reference["binding"] == expected_binding and
                reference["observation"]["end_ns"] <= now_ns < reference["validity"]["end_ns"])
    except (TypeError, ValueError, KeyError):
        return False


class HmacSigner:
    """Operator-provisioned HMAC adapter. Anyone holding this key can attest.

    Do not provision it to an untrusted target, or select it from artifact data.
    An external asymmetric verifier may instead implement sign/verify methods.
    """
    def __init__(self, key):
        if not isinstance(key, bytes) or len(key) < 16:
            raise ValueError("authentication key must be at least 16 bytes")
        self.key = key

    def sign(self, message):
        return hmac.new(self.key, message, hashlib.sha256).hexdigest()

    def verify(self, message, signature):
        return (isinstance(signature, str) and
                re.fullmatch(r"[0-9a-f]{64}", signature) is not None and
                hmac.compare_digest(self.sign(message), signature))


def create(reference, signer):
    """Operator attestation step, NOT an observation producer or host discovery."""
    payload = _payload(reference)
    signature = signer.sign(_canonical(payload))
    if not isinstance(signature, str) or not signature:
        raise ValueError("trusted signer returned no signature")
    return dict(payload, signature=signature)


def verify(artifact, verifier, *, expected_binding=None, now_ns=None):
    try:
        _keys(artifact, "schema version reference signature")
        if artifact["schema"] != SCHEMA or type(artifact["version"]) is not int or artifact["version"] != VERSION:
            return None
        payload = _payload(artifact["reference"])
        if not reference_matches(payload["reference"], expected_binding, now_ns):
            return None
        # Algorithm/key trust comes only from the operator-selected adapter.
        if verifier.verify(_canonical(payload), artifact["signature"]) is not True:
            return None
        return payload["reference"]
    except (TypeError, ValueError, KeyError, AttributeError):
        return None


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def load_verified(path, verifier, *, expected_binding=None, now_ns=None):
    try:
        with Path(path).open(encoding="utf-8") as stream:
            return verify(json.load(stream, object_pairs_hook=_unique_object), verifier,
                          expected_binding=expected_binding, now_ns=now_ns)
    except (OSError, ValueError):
        return None


def observe_host_reference(host_reference_fd, *, proc_root, target_pid, target_tid):
    """Read UNSIGNED topology with an explicitly supplied live user-namespace FD.

    Linux only. The FD is borrowed/duplicated, never discovered via PID 1. All
    namespace FDs remain open through the read bracket. Errors propagate: no
    missing observation becomes evidence. Returned text must be archived and
    reviewed by the external operator before constructing/signing a reference.
    This does not synchronize with io_uring_setup or authenticate any host.
    """
    import fcntl
    for value in (target_pid, target_tid):
        _number(value, 1)
    root = Path(proc_root)
    held = []

    def namespace(fd, expected_type):
        held.append(fd)
        # NS_GET_NSTYPE rejects ordinary files and wrong-kind namespace FDs.
        if fcntl.ioctl(fd, 0xb703) != expected_type:
            raise ValueError("unexpected namespace handle type")
        stat = os.fstat(fd)
        return {"device": stat.st_dev, "inode": stat.st_ino}

    def task(pid, tid):
        path = root / str(pid) / "task" / str(tid)
        before = (path / "stat").read_text(encoding="utf-8")
        namespaces = {}
        for name, kind in (("user", 0x10000000), ("pid", 0x20000000), ("mnt", 0x20000)):
            namespaces[name] = namespace(os.open(path / "ns" / name, os.O_RDONLY | os.O_CLOEXEC), kind)
        status = (path / "status").read_text(encoding="utf-8")
        mountinfo = (path / "mountinfo").read_text(encoding="utf-8")
        after = (path / "stat").read_text(encoding="utf-8")
        # stat field 22 is starttime; comm may itself contain parentheses/spaces.
        def identity(raw):
            close = raw.rfind(")")
            if close < 0 or int(raw.split("(", 1)[0].strip()) != tid:
                raise ValueError("invalid task stat identity")
            return int(raw[close + 1:].split()[19])
        ticks = identity(before)
        if ticks != identity(after):
            raise ValueError("task incarnation changed during observation")
        return {"tgid": pid, "tid": tid, "start_ticks": ticks,
                "namespaces": namespaces, "stat_before": before, "stat_after": after,
                "status": status, "mountinfo": mountinfo}

    try:
        begin = time.monotonic_ns()
        initial = namespace(os.dup(host_reference_fd), 0x10000000)
        boot = (root / "sys/kernel/random/boot_id").read_text(encoding="utf-8").strip()
        _text(boot)
        collector = task(os.getpid(), threading.get_native_id())
        target = task(target_pid, target_tid)
        # PID 1 identifies this procfs view only. It does not authenticate host
        # membership and is not the source of the initial user-namespace FD.
        view = namespace(os.open(root / "1/ns/pid", os.O_RDONLY | os.O_CLOEXEC), 0x20000000)
        end = time.monotonic_ns()
        return {"kind": "unsigned-host-topology-observation", "version": 1,
                "boot_id": boot, "proc_root": str(root), "procfs_ns": view,
                "begin_ns": begin, "end_ns": end, "reference_namespace": initial,
                "collector": collector, "target": target}
    finally:
        for fd in reversed(held):
            os.close(fd)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path,
                        help="operator-reviewed HOST-SUPPLIED version-2 reference payload")
    parser.add_argument("--key", required=True, type=Path,
                        help="externally provisioned signing key; never copied into the artifact")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        reference = json.loads(args.input.read_text(encoding="utf-8"), object_pairs_hook=_unique_object)
        artifact = create(reference, HmacSigner(args.key.read_bytes()))
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(artifact, stream, sort_keys=True, indent=2)
            stream.write("\n")
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
