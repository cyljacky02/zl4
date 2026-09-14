"""Conservative Python publication adapter for the A7 manifest/store contract."""
import hashlib
import json
import time
from pathlib import Path

STATUSES = {"invalid", "unestablished", "failed", "pass"}
REQUIRED = {"A1", "A2", "A3", "A4", "A5", "A6"}


def _hash(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def publish(attempt_dir, raw_dir, *, evidence=None):
    """Freeze raw artifacts and publish explicit A7 milestones/result.

    A pass is impossible unless every required A1-A6 evidence item is present
    and explicitly verified by a producer; absent external probes are merely
    unestablished and never become a CI failure by implication.
    """
    root, raw = Path(attempt_dir), Path(raw_dir)
    root.mkdir(parents=True, exist_ok=True)
    frozen = []
    for path in sorted(raw.rglob("*")):
        if path.is_file():
            frozen.append({"path": str(path.relative_to(raw)), "sha256": _hash(path), "bytes": path.stat().st_size})
    (root / "raw-index.json").write_text(json.dumps({"schema": "zl4-validation-raw-index", "artifacts": frozen}, sort_keys=True) + "\n")
    milestones = [{"status": "invalid", "milestone": "raw-frozen", "monotonic_ns": time.monotonic_ns()}]
    (root / "milestones.jsonl").write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in milestones))
    evidence = evidence or {}
    missing = sorted(REQUIRED - set(evidence))
    status = "pass" if not missing and all(evidence[k] is True for k in REQUIRED) else ("unestablished" if missing else "failed")
    result = {"schema": "zl4-validation-attempt-result", "status": status,
              "product_decision": "not-derived-by-a7", "missing": missing,
              "evidence": evidence, "raw_sha256": _hash(root / "raw-index.json")}
    (root / "result.json").write_text(json.dumps(result, sort_keys=True) + "\n")
    return result
