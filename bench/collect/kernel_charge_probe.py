"""Version matched charged-page probe adapter.

The adapter never substitutes userspace occupancy or refusal counts for kernel
account/release events. An unavailable or source-mismatched probe is explicitly
unestablished.
"""
from dataclasses import dataclass
from pathlib import Path
import hashlib
import json


@dataclass(frozen=True)
class ProbeResult:
    status: str
    reason: str
    source_sha256: str | None = None
    account_events: int = 0
    release_events: int = 0
    refusal_events: int = 0


def inspect(path, *, expected_kernel_source=None, expected_attach_sites=()):
    path = Path(path)
    if not path.exists():
        return ProbeResult("unestablished", "probe-unavailable")
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    try:
        doc = json.loads(raw)
        if doc.get("schema") != "zl4-kernel-charge-probe" or doc.get("version") != 1:
            return ProbeResult("unestablished", "probe-schema", digest)
        if expected_kernel_source is not None and doc.get("kernel_source") != expected_kernel_source:
            return ProbeResult("unestablished", "kernel-source-mismatch", digest)
        sites = tuple(doc.get("attach_sites", ()))
        if tuple(expected_attach_sites) != sites:
            return ProbeResult("unestablished", "attach-site-mismatch", digest)
        events = doc.get("events")
        if not isinstance(events, list):
            return ProbeResult("unestablished", "event-stream-missing", digest)
        account = sum(e.get("kind") == "account" for e in events)
        release = sum(e.get("kind") == "release" for e in events)
        refusal = sum(e.get("kind") == "refusal" for e in events)
        if account != release + refusal:
            return ProbeResult("unestablished", "account-release-reconciliation", digest, account, release, refusal)
        return ProbeResult("present", "source-and-events-validated", digest, account, release, refusal)
    except (OSError, ValueError, TypeError, KeyError):
        return ProbeResult("unestablished", "malformed-probe", digest)
