"""Explicit Linux correctness fixture at real exported-stream/recovery seams.

Run: python3 bench/collect/test_a6_proxy.py --proxy /abs/zl4-evidence
     --replacement /abs/zl4-four-slot-evidence --output /abs/fresh-directory
No performance rows, kernel charged-page claim or product verdict. A missing
binary, unsupported platform, startup failure or unarmed notification is a
nonzero fixture failure, never a skipped/passing validation result.
"""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import socket
import subprocess
import sys
import threading
import time

from live_journal import LiveReader
from recovery import Deadlines, listen_inodes, recover_from_live
from startup_config import ReplacementSpec

ECHO = """import socket,sys,threading
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(('127.0.0.1',int(sys.argv[1]))); s.listen()
def echo(c):
 with c:
  try:
   while True:
    b=c.recv(65536)
    if not b: break
    c.sendall(b)
  except OSError: pass
while True:
 c,a=s.accept(); threading.Thread(target=echo,args=(c,),daemon=True).start()
"""


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run(proxy, replacement, output):
    if sys.platform != "linux" or platform.machine().lower() not in ("x86_64", "amd64"):
        raise RuntimeError("requires Linux x86_64; not executed")
    proxy, replacement, root = Path(proxy).resolve(), Path(replacement).resolve(), Path(output)
    root.mkdir(mode=0o700, exist_ok=False)
    # Archive actual artifact/config source bytes before invoking them.
    artifacts = {}
    for name, path in (("old", proxy), ("replacement", replacement)):
        binary = path.read_bytes()
        artifacts[name] = dict(path=str(path), sha256=hashlib.sha256(binary).hexdigest())
    backend_port, service_port = free_port(), free_port()
    while service_port == backend_port:
        service_port = free_port()
    base = ("workers 1\naffinity off\nlog info\nmax_conns 512\n"
            "drain_timeout 60s\nbuffers 8192\nbuffer_size 32k\nsq_entries 1024\n"
            "listen tcp 127.0.0.1:%d {\n idle_timeout 60s\n recv_bundle off\n"
            " sndbuf 65536\n recv_high 524288\n zerocopy_min %s\n server 127.0.0.1:%d\n}\n")
    for name, threshold in (("old", "16384"), ("replacement", "off")):
        (root / (name + ".conf")).write_text(base % (service_port, threshold, backend_port))
        (root / (name + "-evidence")).mkdir()
    (root / "prearm").mkdir()
    children, peers, senders, streams = [], [], [], []
    reader = None
    result = None
    try:
        def launch(argv, name):
            out = (root / (name + ".stdout")).open("xb")
            err = (root / (name + ".stderr")).open("xb")
            streams.extend((out, err))
            child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=out, stderr=err)
            children.append(child)
            return child
        backend = launch([sys.executable, "-c", ECHO, str(backend_port)], "backend")
        old = launch([str(proxy), "-c", str(root / "old.conf"),
                      "--evidence-dir", str(root / "old-evidence")], "old")
        until = time.monotonic() + 10
        while not listen_inodes(old.pid, service_port) or not listen_inodes(backend.pid, backend_port):
            if old.poll() is not None or backend.poll() is not None or time.monotonic() >= until:
                raise RuntimeError("real proxy/backend startup failed; see captured stderr")
            time.sleep(.01)
        provenance = json.loads((root / "old-evidence/process.json").read_text())
        run_id = bytes(provenance["run_id"])
        reader = LiveReader(old, root / "old-evidence/worker-0.live", run_id=run_id,
                            worker=0, archive_directory=root / "prearm")
        # Four independent deterministic uploads, no response reads: the closed
        # receive windows must actually leave an owed notification/pin observed.
        payload = bytes(range(256)) * 32768
        def upload(peer):
            try:
                peer.sendall(payload)
            except OSError:
                pass  # intentionally interrupted; not a byte-integrity pass
        for _ in range(4):
            peer = socket.socket()
            peer.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            peer.settimeout(15)
            peer.connect(("127.0.0.1", service_port))
            peers.append(peer)
            sender = threading.Thread(target=upload, args=(peer,), daemon=True)
            senders.append(sender); sender.start()
        until = time.monotonic() + 10
        while True:
            snapshot = reader.poll()
            if not snapshot.complete:
                raise RuntimeError("real live recorder incomplete: %r" % (snapshot.errors,))
            if any(s.zc_pending or s.zc_pin or any(slot["state"] == "owed" for slot in s.slots)
                   for s in snapshot.connections):
                break
            if old.poll() is not None or time.monotonic() >= until:
                raise RuntimeError("real pending-notification scenario UNARMED; not a pass")
            time.sleep(.005)
        reader.close(); reader = None
        # Typed startup proof: the replacement must be the declared four-slot
        # artifact running the declared "off" configuration with a fresh run
        # identity. This fixture changes binary and threshold together, so it
        # is a recovery correctness check, not a rollback-off/four row.
        replacement_config_sha = hashlib.sha256((root / "replacement.conf").read_bytes()).hexdigest()
        spec = ReplacementSpec(replacement, "sha256:" + artifacts["replacement"]["sha256"],
                               root / "replacement.conf", "sha256:" + replacement_config_sha,
                               root / "replacement-evidence", {"slots": 4, "zerocopy_min": 0}, run_id)
        result = recover_from_live(old, live_path=root / "old-evidence/worker-0.live",
            expected_run_id=run_id, expected_worker=0, output=root / "recovery",
            replacement_argv=[str(replacement), "-c", str(root / "replacement.conf"),
                              "--evidence-dir", str(root / "replacement-evidence")],
            config_identity="sha256:" + replacement_config_sha,
            port=service_port, payload=bytes(range(256)) * 3,
            replacement_spec=spec, deadlines=Deadlines(.5, 10, .01, 2))
        if result.replacement is not None:
            children.append(result.replacement)
        if not result.report["recovery_observed"]:
            raise RuntimeError("real owned recovery incomplete: %r" % result.report)
        # Startup bytes, not argv, must prove the old threshold and replacement
        # compiled layout. Full effective config compatibility remains separate.
        startup = (root / "old.stderr").read_text()
        new_startup = (root / "recovery/replacement.stderr").read_text()
        if "16384+ bytes go SEND_ZC/SENDMSG_ZC" not in startup:
            raise RuntimeError("old startup threshold proof absent")
        if "4 notification slots per direction" not in new_startup or "bytes go SEND_ZC/SENDMSG_ZC" in new_startup:
            raise RuntimeError("replacement four-slot/off startup proof absent or contradictory")
        (root / "fixture-result.json").write_text(json.dumps(dict(
            correctness_observed=True, validation_row=False, artifacts=artifacts,
            startup_proof=result.report["startup_proof"],
            config_compatibility="typed-startup-proof-only; not a rollback-off/four row",
            interrupted_upload_integrity="not-claimed",
            pending_release="not-inferred-from-exit", test_timing=True), indent=2))
        return result
    finally:
        if reader is not None: reader.close()
        for peer in peers:
            try: peer.shutdown(socket.SHUT_RDWR)
            except OSError: pass
            peer.close()
        for sender in senders: sender.join(timeout=2)
        for child in reversed(children):
            if child.poll() is None: child.kill()
            child.wait(timeout=2)
        for stream in streams: stream.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--proxy", required=True)
    parser.add_argument("--replacement", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    run(args.proxy, args.replacement, args.output)
