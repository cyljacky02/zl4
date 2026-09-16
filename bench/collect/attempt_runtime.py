"""Standalone native owned-launch adapter; not yet wired into acquisition.

Invoke before ANY collector/store publication. The helper, not this wrapper,
sets the one CLOCK_MONOTONIC envelope. Its result is a bounded observation,
never durable archive finality, notification release, or a row verdict.
Caller supplies an exclusively owned fresh delegated cgroup-v2 domain and a
trusted native helper. No provisioning, shell command or migration fallback.
Targets must not escape the domain or attack same-UID authorities.
"""
from dataclasses import dataclass
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Sequence


@dataclass(frozen=True)
class LaunchObservation:
    """Primary-authority observations only; guardian actions may be unobserved.

    kill_requested means at least one cgroup.kill write returned success, not
    delivery or exit. kill_failed preserves any failed write even after retry.
    subtree_empty is a separate sampled kernel observation, never pin release.
    """
    start_ns: int
    deadline_ns: int
    outcome: str
    kill_attempted: bool
    kill_requested: bool
    kill_failed: bool
    subtree_empty: bool
    target_status: int | None

    @property
    def durable_final_witness(self) -> bool:
        return False


def parse_observation(data: bytes, returncode: int) -> LaunchObservation:
    """Strict diagnostic protocol, not an arbitrary quiescence Boolean API."""
    if len(data) > 512 or not data.endswith(b"\n"):
        raise ValueError("missing or oversized native observation")

    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate observation field")
            result[key] = value
        return result

    try:
        value = json.loads(data, object_pairs_hook=unique)
    except (ValueError, UnicodeError) as exc:
        raise ValueError("invalid native observation") from exc
    fields = {"version", "start_ns", "deadline_ns", "outcome", "kill_attempted", "kill_requested", "kill_failed", "subtree_empty", "target_status"}
    if not isinstance(value, dict) or set(value) != fields or type(value["version"]) is not int or value["version"] != 1:
        raise ValueError("unknown native observation schema")
    for key in ("start_ns", "deadline_ns"):
        if type(value[key]) is not int or not 0 <= value[key] <= 2**64 - 1:
            raise ValueError("invalid envelope integer")
    for key in ("kill_attempted", "kill_requested", "kill_failed", "subtree_empty"):
        if type(value[key]) is not bool:
            raise ValueError("invalid observation flag")
    if value["kill_attempted"] != (value["kill_requested"] or value["kill_failed"]):
        raise ValueError("kill request/result contradiction")
    status = value["target_status"]
    if status is not None and (type(status) is not int or not 0 <= status <= 2**32 - 1):
        raise ValueError("invalid raw wait status")
    outcome = value["outcome"]
    if outcome not in ("bootstrap", "natural", "target_failed", "deadline", "authority", "descendants"):
        raise ValueError("unknown native outcome")
    if outcome != "bootstrap" and value["deadline_ns"] <= value["start_ns"]:
        raise ValueError("invalid immutable envelope")
    if (returncode == 0) != (outcome == "natural"):
        raise ValueError("native exit/observation contradiction")
    if outcome == "natural" and (not value["subtree_empty"] or value["kill_attempted"] or status != 0):
        raise ValueError("natural completion without clean subtree observation")
    if outcome == "target_failed" and (not value["subtree_empty"] or status in (None, 0)):
        raise ValueError("missing failed target exit")
    return LaunchObservation(**{k: v for k, v in value.items() if k != "version"})


def run_contained(helper: Path, cgroup: Path, budget_ns: int, argv: Sequence[str]) -> LaunchObservation:
    """One real helper invocation; no retry or envelope extension on failure.

    Native kill acknowledgement and subtree observation remain separate. This
    function cannot grant durable final-prefix success, even on natural exit.
    """
    if sys.platform != "linux":
        raise RuntimeError("native Linux containment is not executed on this platform")
    if type(budget_ns) is not int or not 0 < budget_ns <= 2**64 - 1:
        raise ValueError("positive u64 budget required")
    helper, cgroup = Path(helper), Path(cgroup)
    if not helper.is_absolute() or not helper.is_file() or not os.access(helper, os.X_OK):
        raise ValueError("explicit real helper executable required")
    with helper.open("rb") as stream:
        if stream.read(4) != b"\x7fELF":
            raise ValueError("native ELF helper required, not a script")
    if not cgroup.is_absolute() or not argv or not Path(argv[0]).is_absolute():
        raise ValueError("absolute existing cgroup and executable required")
    if isinstance(argv, (str, bytes)) or len(argv) > 256 or any(not isinstance(a, str) or "\0" in a for a in argv):
        raise ValueError("invalid target argv")
    # Targets cannot inherit this pipe: the native gate closes management FDs
    # and redirects stdio before exec. No caller-provided success predicate.
    command = [str(helper), "--cgroup", str(cgroup), "--budget-ns", str(budget_ns), "--", *argv]
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, close_fds=True) as process:
        assert process.stdout is not None
        data = process.stdout.read(513)
        code = process.wait()
    observation = parse_observation(data, code)
    if observation.outcome != "bootstrap" and observation.deadline_ns - observation.start_ns != budget_ns:
        raise ValueError("helper changed the immutable attempt envelope")
    return observation
