"""Fresh collector-owned attestation request; operator remains the trust root.

The supplied namespace FD and signing command are operator configuration, never
selected from offered claims. Observing topology does not prove host membership.
The command receives an archived request path and an unused response path. Its
signed response must bind exactly the independent observation and challenge.
"""
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import time
from capture import durable_json
from creator import native_device
from host_reference import observe_host_reference, verify, _unique_object, validate_binding


def prepare(output, *, host_reference_fd, target_pid, target_tid, run_id, attempt_id):
    output = Path(output)
    topology = observe_host_reference(host_reference_fd, proc_root="/proc",
                                      target_pid=target_pid, target_tid=target_tid)
    def identity(task):
        return {"boot_id": topology["boot_id"], "procfs_ns": topology["procfs_ns"],
                **{k: task[k] for k in ("tgid", "tid", "start_ticks")}}
    collector = topology["collector"]
    binding = {"boot_id": topology["boot_id"], "run_id": run_id,
               "attempt_id": attempt_id, "challenge": secrets.token_hex(32),
               "collector": {"identity": identity(collector),
                             "user_ns": collector["namespaces"]["user"],
                             "pid_ns": collector["namespaces"]["pid"],
                             "mount_ns": collector["namespaces"]["mnt"]},
               "subject": identity(topology["target"])}
    validate_binding(binding)
    durable_json(output / "host-topology.json", topology)
    request = {"expected_binding": binding,
               "topology_sha256": hashlib.sha256((output / "host-topology.json").read_bytes()).hexdigest(),
               "reference_namespace": topology["reference_namespace"],
               "observation_begin_ns": topology["begin_ns"],
               "observation_end_ns": topology["end_ns"]}
    durable_json(output / "host-reference-request.json", request)
    return request


def authenticate_response(output, request, verifier, *, now_ns=None):
    """Verify offered bytes, never copy expected binding out of their claims."""
    output = Path(output)
    with (output / "host-reference-response.json").open("rb") as stream:
        data = stream.read((1 << 20) + 1)
    if len(data) > 1 << 20:
        raise ValueError("host reference exceeds bound")
    artifact = json.loads(data, object_pairs_hook=_unique_object)
    context = {"expected_binding": request["expected_binding"],
               "now_ns": time.monotonic_ns() if now_ns is None else now_ns}
    reference = verify(artifact, verifier, **context)
    if reference is None:
        raise ValueError("host reference signature, context or time mismatch")
    if reference["provenance"]["topology_sha256"] != request["topology_sha256"]:
        raise ValueError("host reference topology digest mismatch")
    namespace = request["reference_namespace"]
    if (reference["device_major_minor"] != list(native_device(namespace["device"]))
            or reference["inode"] != namespace["inode"]):
        raise ValueError("host reference differs from supplied retained namespace FD")
    durable_json(output / "reference-context.json", context)
    durable_json(output / "host-reference.json", artifact)
    return artifact, context


def request_attestation(output, request, command, verifier, timeout_s=10):
    """Bounded external operator adapter. No implicit signing or key generation."""
    if not command or any(not isinstance(arg, str) or not arg for arg in command):
        raise ValueError("explicit operator attestation command required")
    output = Path(output)
    response = output / "host-reference-response.json"
    if response.exists():
        raise ValueError("attestation response already exists")
    with (output / "attestor.stdout").open("xb") as stdout, (output / "attestor.stderr").open("xb") as stderr:
        try:
            result = subprocess.run([*command, str(output / "host-reference-request.json"), str(response)],
                                    stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                    timeout=timeout_s, check=False)
        finally:
            for stream in (stdout, stderr):
                stream.flush()
                os.fsync(stream.fileno())
    if result.returncode != 0:
        raise ValueError("operator attestation adapter failed")
    return authenticate_response(output, request, verifier)
