"""Strict startup provenance verification for recovery replacements."""
from dataclasses import dataclass
import hashlib, json
from pathlib import Path

@dataclass(frozen=True)
class ReplacementSpec:
    executable: Path
    executable_sha256: str
    config_source: Path
    config_sha256: str
    evidence_dir: Path
    expected_config: dict
    expected_run_id: bytes

    def __post_init__(self):
        if len(self.expected_run_id) != 16: raise ValueError("expected_run_id must be 16 bytes")
        if not self.executable_sha256.startswith("sha256:") or not self.config_sha256.startswith("sha256:"):
            raise ValueError("hashes must be sha256:<hex>")
        required = {"slots", "zerocopy_min"}
        if not required <= self.expected_config.keys():
            raise ValueError("expected effective config must include slots and zerocopy_min")

def sha256(path: Path) -> str:
    h=hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda:f.read(1024*1024), b""): h.update(block)
    return "sha256:"+h.hexdigest()

def verify_startup(spec: ReplacementSpec, pid: int) -> dict:
    exe = Path(f"/proc/{pid}/exe")
    actual = sha256(exe)
    if actual != spec.executable_sha256: raise ValueError("replacement executable hash mismatch")
    if Path(spec.executable).resolve() != exe.resolve(): raise ValueError("replacement executable identity mismatch")
    if sha256(spec.config_source) != spec.config_sha256: raise ValueError("config source hash mismatch")
    cfg = json.loads((spec.evidence_dir / "effective-config.json").read_text())
    proc = json.loads((spec.evidence_dir / "process.json").read_text())
    rid = proc.get("run_id")
    if not isinstance(rid, list) or bytes(rid) != spec.expected_run_id: raise ValueError("startup run id mismatch")
    if cfg.get("run_id") != rid: raise ValueError("effective config run id mismatch")
    for key, value in spec.expected_config.items():
        if key not in cfg or cfg[key] != value: raise ValueError("effective config mismatch: "+key)
    return {"pid": pid, "executable_sha256": actual, "config_sha256": spec.config_sha256,
            "run_id": spec.expected_run_id.hex(), "effective_config": cfg}
