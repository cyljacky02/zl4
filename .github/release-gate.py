#!/usr/bin/env python3
"""The release gate: does the evidence qualify this candidate binary? (#192)

    python3 .github/release-gate.py <manifest> <candidate> <revision> <version> <evidence-dir>

Reads one manifest of named suites and cases, the candidate binary itself,
and an evidence directory holding one subdirectory per kernel lane. A lane
holds one raw attempt record per run of a case, `<suite>.<case>.<n>.log`, as
.github/wire_case.py writes it, and `SHA256SUMS` over every attempt, which
.github/wire-lane.sh writes last.

The manifest states the release's lanes and cases; it does not decide what a
release requires. Its lanes must be exactly the kernels test.yml boots, its
cases exactly those wire_case.py runs, and these must include the suites and
planted controls named below. So no edit to one of the files can drop a
kernel, a suite or a control: the gate fails until the others agree. What
fails when two of them drop the same thing together is the self-tests, whose
fixtures spell it out; so the gate also requires the job that runs those, in
no matrix and on no condition. A lab manifest, for other kernels, therefore
never passes; its evidence is still accounted, and its problems reported.

The gate passes only when every lane the manifest names holds an attempt of
every case it names, and nothing else; when every attempt is complete and
well formed, ran the candidate (the sha256 of the proxy's running executable
equals the candidate's), printed the identity this revision and version
build, ran on the manifest's architecture, on its lane's kernel, in the
lane's one boot, under the isolation policy below; and when every retained
attempt reported its case's expected outcome. A product case must PASS. A
planted control must report the fault it planted: an observer that cannot
see it fails the gate too.

Nothing else authorizes a release: not a wrapper's exit status, not an
aggregate count, not a source revision without the binary, and not a
historical receipt, which names another revision or another binary.

Exits 0 with one verdict line, or 1 after one ::error:: line per problem.
Usage errors exit 2.
"""
import ast
import hashlib
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
# Required whatever the manifest and wire_case.py both say.
REQUIRED_SUITES = ("udp", "tcp")
REQUIRED_CONTROLS = ("planted-wrong-recipient", "planted-altered-payload",
                     "planted-missing-pressure", "planted-absent-workload")
# test.yml's job that runs the self-tests, exactly, comments and blank lines
# aside; and the self-tests it must run, with the variable of each canary.
SELF_TESTS_JOB = """\
  self-tests:
    name: self-tests
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v4
      - name: Lane accounting and release self-tests
        shell: bash
        run: bash .github/self-tests.sh
"""
SELF_TESTS = {"account-lane-test.sh": "ACCOUNT_LANE_TEST_CANARY", "archive-release-test.sh": "",
              "release-gate-test.sh": "RELEASE_GATE_TEST_CANARY", "wire-lane-test.sh": ""}
ARCH_OF_ELF_MACHINE = {0x3E: "x86_64", 0xB7: "aarch64"}
# Header fields, in order, each exactly once.
HEADER = ["suite", "case", "attempt", "revision", "binary-sha256", "version", "arch",
          "kernel", "boot-id", "policy", "workload", "pressure"]
# The reasons an observer can report. Any other word is an unknown outcome.
REASONS = {"wrong-recipient", "altered-payload", "missing-pressure", "absent-workload",
           "missing-reply", "duplicate", "proxy-exit", "harness-error"}
NAME = re.compile(r"^[a-z0-9][a-z0-9-]*$")

errors = []


def error(msg):
    if msg not in errors:
        errors.append(msg)


def read_bytes(path, what):
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError as e:
        error(f"{what} could not be read: {path}: {e.strerror}")
        return None


def read_text(path, what):
    data = read_bytes(path, what)
    if data is None:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        error(f"{what} is not UTF-8 text: {path}")
        return None


def parse_manifest(path):
    """(arch, identity suffix, [lanes], {(suite, case): expected outcome})"""
    text = read_text(path, "the manifest")
    if text is None:
        return None
    if text and not text.endswith("\n"):
        error(f"the manifest's last row is cut off: {path}")
    target, lanes, cases = None, [], {}
    for n, line in enumerate(text.splitlines(), 1):
        if not line or line.startswith("#"):
            continue
        f = line.split("\t")
        if f[0] == "target" and len(f) in (2, 3) and target is None:
            target = (f[1], f[2] if len(f) == 3 else "")
        elif f[0] == "lane" and len(f) == 2 and re.fullmatch(r"\d+\.\d+\.\d+", f[1]):
            if f[1] in lanes:
                error(f"the manifest names lane {f[1]} twice")
            lanes.append(f[1])
        elif (f[0] == "case" and len(f) == 4 and NAME.match(f[1]) and NAME.match(f[2]) and
              ((f[1] != "control" and f[3] == "PASS") or
               (f[1] == "control" and f[3].startswith("FAIL ") and f[3][5:] in REASONS and
                f[2] == "planted-" + f[3][5:]))):
            if (f[1], f[2]) in cases:
                error(f"the manifest names case {f[1]}/{f[2]} twice")
            cases[(f[1], f[2])] = f[3]
        else:
            error(f"malformed manifest row {n}: {line}")
    if target is None:
        error("the manifest names no target")
    elif target[0] not in ARCH_OF_ELF_MACHINE.values():
        error(f"the manifest's target architecture is unknown: {target[0]}")
    if not lanes:
        error("the manifest names no lane")
    if not cases:
        error("the manifest names no case")
    if target is None:
        return None
    return target[0], target[1], lanes, cases


def supported_lanes():
    """The kernels test.yml boots: its matrix without `runner`, whose kernel is not pinned."""
    path = os.path.join(HERE, "workflows", "test.yml")
    text = read_text(path, "test.yml")
    if text is None:
        return None
    rows = re.findall(r"^ +kernel: \[(.*)\]$", text, re.MULTILINE)
    lanes = [k for k in rows[0].split(", ") if k != "runner"] if len(rows) == 1 else []
    if not lanes or not all(re.fullmatch(r"\d+\.\d+\.\d+", k) for k in lanes):
        error(f"test.yml's kernel matrix could not be read: {path}")
        return None
    return lanes


def producer_cases():
    """The cases wire_case.py runs: its CASES, read and not executed."""
    path = os.path.join(HERE, "wire_case.py")
    text = read_text(path, "wire_case.py")
    if text is None:
        return None
    try:
        values = [ast.literal_eval(s.value) for s in ast.parse(text).body
                  if isinstance(s, ast.Assign) and ast.unparse(s.targets[0]) == "CASES"]
        (names,) = values
        cases = {(suite, case) for suite, case in (name.split("/") for name in names)}
    except (SyntaxError, ValueError, TypeError, AttributeError):
        error(f"wire_case.py's cases could not be read: {path}")
        return None
    return cases


def check_self_tests():
    """The self-tests run in the workflow a release calls, whatever its matrix holds."""
    text = read_text(os.path.join(HERE, "workflows", "test.yml"), "test.yml")
    if text is not None:
        lines = [x for x in text.partition("\njobs:\n")[2].splitlines() if x.strip() and not x.lstrip().startswith("#")]
        starts = [i for i, x in enumerate(lines) if x == "  self-tests:"]
        if len(starts) != 1:
            error(f"test.yml has {'no job' if not starts else 'more than one job'} self-tests")
        else:
            rest = lines[starts[0] + 1:]
            end = next((i for i, x in enumerate(rest) if not x.startswith("   ")), len(rest))
            got, want = ["  self-tests:"] + rest[:end], SELF_TESTS_JOB.splitlines()
            if got != want:
                at = next((i for i, (a, b) in enumerate(zip(got, want)) if a != b), min(len(got), len(want)))
                where = got[at].strip() if at < len(got) else "its end"
                error(f"test.yml's job self-tests is not the one the gate requires, from: {where}")
    text = read_text(os.path.join(HERE, "self-tests.sh"), "self-tests.sh")
    if text is not None:
        runs = dict(re.findall(r"^self_test (\S+)(?: (\S+) '.*')?$", text, re.MULTILINE))
        for name, canary in SELF_TESTS.items():
            if name not in runs:
                error(f"self-tests.sh does not run {name}")
            elif runs[name] != canary:
                error(f"self-tests.sh does not run {name} with its canary {canary}")


def check_coverage(lanes, cases):
    """The manifest against what a release requires, both ways."""
    supported, runs = supported_lanes(), producer_cases()
    if supported is not None:
        for lane in supported:
            if lane not in lanes:
                error(f"the manifest does not name the required kernel lane {lane}")
        for lane in lanes:
            if lane not in supported:
                error(f"the manifest names lane {lane}, which test.yml does not boot")
    for suite in REQUIRED_SUITES:
        if not any(s == suite for s, _ in cases):
            error(f"the manifest names no case of the required suite {suite}")
    required = {("control", c) for c in REQUIRED_CONTROLS} | (runs or set())
    for suite, case in sorted(required - cases.keys()):
        error(f"the manifest does not name the required case {suite}/{case}")
    if runs is not None:
        for suite, case in sorted(cases.keys() - runs):
            error(f"the manifest names {suite}/{case}, which wire_case.py does not run")


def candidate_identity(path):
    data = read_bytes(path, "the candidate")
    if data is None:
        return None
    if len(data) < 20 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        error(f"the candidate is not a 64-bit little-endian ELF file: {path}")
        return None
    machine = int.from_bytes(data[18:20], "little")
    return hashlib.sha256(data).hexdigest(), ARCH_OF_ELF_MACHINE.get(machine, f"e_machine {machine:#x}")


def parse_attempt(data, where):
    """Parse exactly the bytes just checked against the lane seal."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        error(f"{where}: the attempt is not UTF-8 text")
        return None
    if not text.endswith("end\n"):
        error(f"{where}: the attempt is incomplete: it does not end with its end line")
        return None
    lines = text[:-1].split("\n")
    if lines[0] != "zl4-wire-attempt 1":
        error(f"{where}: not an attempt record of a known version")
        return None
    body = lines[1:-1]
    fields, i = {}, 0
    for key in HEADER:
        if i >= len(body) or not body[i].startswith(key + " "):
            error(f"{where}: malformed attempt: expected '{key}' at line {i + 2}")
            return None
        fields[key] = body[i][len(key) + 1:]
        i += 1
    observed, outcome = [], None
    for line in body[i:]:
        if line.startswith("observe "):
            if outcome is not None:
                error(f"{where}: malformed attempt: an observation follows the outcome")
                return None
            observed.append(line)
        elif line.startswith("outcome ") and outcome is None:
            outcome = line[len("outcome "):]
        else:
            error(f"{where}: malformed attempt: unexpected line: {line[:120]}")
            return None
    if outcome is None:
        error(f"{where}: the attempt reports no outcome")
        return None
    if outcome == "SKIP" or outcome.startswith("SKIP "):
        error(f"{where}: skipped a required case")
        return None
    if not (outcome == "PASS" or (outcome.startswith("FAIL ") and outcome[5:] in REASONS)):
        error(f"{where}: unknown outcome: {outcome[:120]}")
        return None
    fields["outcome"] = outcome
    fields["observed"] = observed
    return fields


def observations_match(a):
    """Reconcile both peers, not just the observer's verdict. Exact singleton
    rows also reject missing, duplicated, truncated and unknown observations.
    Metrics and proxy logs are supplementary, never proof of delivery.
    """
    rows, metrics = [], {}
    for line in a["observed"]:
        if line.startswith("observe proxy-log "):
            continue
        if line.startswith("observe metric "):
            m = re.fullmatch(r"observe metric (zl4_\S+) ([0-9]+)", line)
            if not m or m[1] in metrics:
                return False
            metrics[m[1]] = m[2]
            continue
        rows.append(line[len("observe "):])
    if metrics.get("zl4_workers") != "1":
        return False

    def counters_match(size, packets):
        # The writer omits zero-valued counters. Queue counts can contradict
        # delivery, but cannot establish it in the absence of peer records.
        for direction in ("up", "down"):
            if metrics.get("zl4_bytes_" + direction, "0") != str(size):
                return False
            if metrics.get("zl4_udp_packets_" + direction, "0") != str(packets):
                return False
        return True
    if rows[:1] != ["port-range 40000 40031"] or rows[-1:] != ["proxy-exit 0"]:
        return False
    rows = rows[1:-1]
    name = a["suite"] + "/" + a["case"]
    pressure = a["pressure"]
    if name == "tcp/bytes-and-eof":
        sha = "287f0cef478c3ccdd8b4b9627a4d1388ea7ed309dbfc5fba684753a482dbb354"
        return (a["workload"] == "sent=262144" and counters_match(262144, 0) and pressure == "none" and rows == [
            f"tcp-sent 262144 {sha}", f"tcp-a 262144:{sha}", "tcp-b",
            f"tcp-client-received 262144 {sha} eof"])

    if name in ("udp/established-under-port-exhaustion", "control/planted-missing-pressure"):
        if a["suite"] == "udp":
            if pressure != "port-range-exhausted held=31 probe=EAGAIN observed=yes":
                return False
        elif not re.fullmatch(r"port-range-exhausted held=0 probe=bound:400(?:[0-2][0-9]|3[01]) observed=no", pressure):
            return False
        sizes = [512] * 9
    elif name in ("udp/exact-recipient", "control/planted-wrong-recipient",
                  "control/planted-altered-payload", "control/planted-absent-workload"):
        if pressure != "none" or rows[:1] != ["udp-whole-limit 16340"]:
            return False
        rows = rows[1:]
        sizes = ([8, 9, 64, 512, 1200, 1472, 4000, 8192, 16340] * 2)[:16]
        if name == "control/planted-absent-workload":
            sizes = []
    else:
        return False
    if not counters_match(sum(sizes), len(sizes)):
        return False
    if a["workload"] != f"sent={len(sizes)}" or len(rows) != 4:
        return False
    # The planted relay corrupts every datagram longer than the nonce.
    altered = name == "control/planted-altered-payload"
    packets = [f"{None if altered and size > 8 else i}:{size}" for i, size in enumerate(sizes)]
    wrong = name == "control/planted-wrong-recipient"
    peer = rows[2 if wrong else 1].split()
    port = peer[1].split(":")[-1] if len(peer) > 1 else ""
    if packets and not re.fullmatch(r"400(?:[0-2][0-9]|3[01])", port):
        return False
    received = "".join(f" {packet}:{port}" for packet in packets)
    replies = "".join(f" {packet}:127.0.0.1:31001" for packet in packets)
    return rows == [f"udp-sent {len(sizes)}", "udp-a" + ("" if wrong else received),
                    "udp-b" + (received if wrong else ""), "udp-replies" + replies]


def policy_problems(policy):
    parts = policy.split()
    kv = dict(p.split("=", 1) for p in parts if "=" in p)
    problems = []
    if len(parts) != 6 or set(kv) != {"uid", "cap_eff", "no_new_privs", "io_uring_disabled", "netns", "init_netns"}:
        problems.append("malformed runtime policy")
    if not re.fullmatch(r"[1-9][0-9]*", kv.get("uid", "")):
        problems.append("the proxy ran as root")
    if kv.get("cap_eff") != "0000000000000000":
        problems.append("the proxy ran with capabilities")
    if kv.get("no_new_privs") != "1":
        problems.append("the proxy could gain privileges")
    if kv.get("io_uring_disabled") != "0":
        problems.append("io_uring was restricted")
    if any(not re.fullmatch(r"net:\[[1-9][0-9]*\]", kv.get(k, "")) for k in ("netns", "init_netns")) or kv["netns"] == kv["init_netns"]:
        problems.append("the case did not run in its own network namespace")
    return problems


def account_lane(lane, lane_dir, manifest, revision, version, cand):
    arch, suffix, _, cases = manifest
    sums_path = os.path.join(lane_dir, "SHA256SUMS")
    sums_text = read_text(sums_path, f"{lane}: the lane's SHA256SUMS")
    if sums_text is None:
        return 0
    if sums_text and not sums_text.endswith("\n"):
        error(f"{lane}: SHA256SUMS is cut off")
        return 0
    sums = {}
    for line in sums_text.splitlines():
        m = re.fullmatch(r"([0-9a-f]{64})  ([^/]+)", line)
        if not m or m.group(2) in sums:
            error(f"{lane}: malformed or repeated SHA256SUMS row: {line[:120]}")
            return 0
        sums[m.group(2)] = m.group(1)
    try:
        present = sorted(os.listdir(lane_dir))
    except OSError as e:
        error(f"{lane}: the lane could not be listed: {e.strerror}")
        return 0
    for name in present:
        if name != "SHA256SUMS" and name not in sums:
            error(f"{lane}: {name} is not in SHA256SUMS")
    expected_identity = f"zl4 {version} ({revision[:12]}){suffix}"
    seen, boots, kernels, attempts = {}, set(), set(), 0
    for name in sorted(sums):
        m = re.fullmatch(r"([a-z0-9-]+)\.([a-z0-9-]+)\.([1-9][0-9]*)\.log", name)
        where = f"{lane} {name}"
        if not m:
            error(f"{where}: not an attempt record name")
            continue
        # A record filed under a case is an attempt of it, usable or not:
        # its problems are reported, not a missing case besides.
        seen.setdefault((m.group(1), m.group(2)), []).append(m.group(3))
        path = os.path.join(lane_dir, name)
        data = read_bytes(path, f"{where}: the attempt")
        if data is None:
            continue
        if hashlib.sha256(data).hexdigest() != sums[name]:
            error(f"{where}: does not match SHA256SUMS")
            continue
        suite, case, n = m.group(1), m.group(2), m.group(3)
        where = f"{lane} {suite}/{case} attempt {n}"
        a = parse_attempt(data, where)
        if a is None:
            continue
        attempts += 1
        if (a["suite"], a["case"], a["attempt"]) != (suite, case, n):
            error(f"{where}: the record names {a['suite']}/{a['case']} attempt {a['attempt']}")
            continue
        if a["revision"] != revision:
            error(f"{where}: ran revision {a['revision'][:40]}, not {revision}")
        if a["binary-sha256"] != cand[0]:
            error(f"{where}: ran binary {a['binary-sha256'][:64]}, not the candidate {cand[0]}")
        if a["version"] != expected_identity:
            error(f"{where}: the binary identified itself as '{a['version'][:160]}', not '{expected_identity}'")
        if a["arch"] != arch:
            error(f"{where}: ran on {a['arch'][:40]}, not {arch}")
        if not re.match(re.escape(lane) + r"[-+]", a["kernel"]):
            error(f"{where}: booted kernel {a['kernel'][:80]}, not lane {lane}")
        kernels.add(a["kernel"])
        if not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", a["boot-id"]):
            error(f"{where}: malformed boot id")
        boots.add(a["boot-id"])
        for p in policy_problems(a["policy"]):
            error(f"{where}: {p}")
        want = cases.get((suite, case))
        if want is None:
            error(f"{where}: the manifest names no case {suite}/{case}")
        elif a["outcome"] != want:
            error(f"{where}: {a['outcome']}, expected {want}")
        elif not observations_match(a):
            error(f"{where}: observations do not establish {want}")
    if len(boots) > 1 or len(kernels) > 1:
        error(f"{lane}: attempts come from {len(boots)} boots and {len(kernels)} kernels, not one")
    for (suite, case) in cases:
        if (suite, case) not in seen:
            error(f"{lane} {suite}/{case}: no attempt")
        elif set(seen[suite, case]) != {str(i + 1) for i in range(len(seen[suite, case]))}:
            error(f"{lane} {suite}/{case}: gap in retained attempts")
    return attempts


def main(argv):
    if len(argv) != 6:
        print(__doc__.split("\n\n")[1], file=sys.stderr)
        return 2
    manifest_path, candidate_path, revision, version, evidence = argv[1:]
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        error(f"the revision is not a full commit id: {revision}")
    manifest = parse_manifest(manifest_path)
    cand = candidate_identity(candidate_path)
    if manifest and cand and cand[1] != manifest[0]:
        error(f"the candidate is built for {cand[1]}, not the manifest's {manifest[0]}")
    attempts = 0
    usable = manifest and cand and not errors
    if usable:
        check_coverage(manifest[2], manifest[3])
        check_self_tests()
        # Incomplete coverage has failed the gate already. Account for the
        # evidence there is all the same, to report its own problems.
        try:
            present = sorted(os.listdir(evidence))
        except OSError as e:
            error(f"the evidence directory could not be listed: {evidence}: {e.strerror}")
            present = None
        if present is not None:
            for name in present:
                if name not in manifest[2]:
                    error(f"the evidence holds a lane the manifest does not name: {name}")
            for lane in manifest[2]:
                if lane not in present:
                    error(f"{lane}: no evidence for this lane")
                    continue
                attempts += account_lane(lane, os.path.join(evidence, lane), manifest,
                                         revision, version, cand)
    for e in errors:
        print(f"::error::{e}")
    if errors:
        return 1
    print(f"Release evidence: {len(manifest[2])} lanes, {len(manifest[3])} cases, {attempts} attempts, "
          f"all of candidate {cand[0]} ({cand[1]}) at {revision}.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
