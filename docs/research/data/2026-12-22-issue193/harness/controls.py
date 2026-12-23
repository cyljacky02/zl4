"""The comparison's controls: a clean run that must report nothing, and planted defects of which each must be reported, alone.
A session whose controls do not all pass measures nothing. `judge` reads them again from the rows, without the laboratory."""
RATE = [5000]


def account(r):
    return r.get("account") or {}


def clean(r):
    a = account(r)
    return r["status"] == "ok" and not r["invalid"] and not r["failures"] and a["offered"] > 0 and not any(a[k] for k in ("missing", "late", "dup", "corrupt", "foreign", "stale"))


def only(want, *others, failure=None):
    """`want` and none of `others`; and reported as this failure of the contender, or as none."""
    return lambda r: (r["status"] == "ok" and bool(want(account(r))) and not any(account(r)[o] for o in others)
                      and bool(r["failures"]) == bool(failure) and all(failure in x for x in r["failures"]))


PLANTS = {
    "loss-up:0.01": only(lambda a: a["up"]["missing"] > 0 and a["down"]["missing"] == 0, "dup", "corrupt", "late"),
    "loss-down:0.01": only(lambda a: a["up"]["missing"] == 0 and a["down"]["missing"] > 0, "dup", "corrupt", "late"),
    "dup:0.01": only(lambda a: a["dup"] > 0 and a["missing"] == 0, "corrupt", "late"),
    "corrupt:0.01": only(lambda a: a["corrupt"] > 0 and a["corrupt"] == a["missing"], "dup", "late", failure="corrupt"),
    "late:0.01:80": only(lambda a: a["late"] > 0 and a["missing"] == 0, "dup", "corrupt"),
}


def port(r):
    return r["rejected"]["8102"]


# case: (workload, its arguments, the rule the row must meet)
CASES = {f"C-clean-{n}": ("w1", dict(name=n, kind="udp64", grid=RATE), clean) for n in ("direct", "zl4", "zl4-nocell", "nginx")}
CASES |= {f"C-{p.split(':')[0]}-{n}": ("w1", dict(name=n, kind="udp64", grid=RATE, plant=[p]), ok) for n in ("direct", "zl4", "nginx") for p, ok in PLANTS.items()}
# On a TCP connection a lost reply is seen as the next one in its place, which the generator counts as foreign.
CASES |= {f"C-tcp-{p.split(':')[0]}-{n}": ("w1", dict(name=n, kind="rr64", grid=RATE, plant=[p]), only(lambda a, k=k: a[k] > 0, failure=f))
          for n in ("zl4", "nginx") for p, k, f in (("corrupt:0.001", "corrupt", "corrupt"), ("loss-down:0.001", "missing", "foreign"))}
CASES |= {f"C-dead-{n}": ("w1", dict(name=n, kind=k, grid=RATE, dead=True), lambda r: r["status"] == "ok" and account(r)["ontime"] == 0 and account(r)["offered"] > 0
                        and any("died" in x for x in r["failures"]))
          for n, k in (("zl4", "udp64"), ("nginx", "churn"))}
CASES |= {
    # A load side that cannot keep up must void the row, whatever the proxy did.
    "C-weak-generator": ("w1", dict(name="direct", kind="udp64", grid=[900000]), lambda r: bool(r.get("invalid") or r.get("invalid_steps"))),
    "C-foreign": ("w1", dict(name="zl4", kind="udp64", grid=RATE, plant=["foreign:0.01"]),
                  lambda r: r["status"] == "ok" and account(r)["foreign"] > 0 and any("foreign" in x for x in r["failures"]) and not any("foreign" in x for x in r["invalid"])),
    # Loss planted at the backend is work the proxy did not get through: `not_forwarded`, none of it the kernel's.
    **{f"C-not-forwarded-{n}": ("w1", dict(name=n, kind="udp64", grid=RATE, plant=["loss-up:0.02"]),
                                lambda r: r["status"] == "ok" and port(r)["up"]["kernel"] == 0 < port(r)["up"]["not_forwarded"] == account(r)["up"]["missing"]
                                and port(r)["down"]["kernel"] == port(r)["down"]["not_forwarded"] == 0) for n in ("zl4", "nginx")},
    # A proxy stopped for a second overflows its own socket: the kernel's loss, none of it `not_forwarded`.
    **{f"C-kernel-drop-{n}": ("w1", dict(name=n, kind="udp64", grid=[20000], frozen=True),
                              lambda r: r["status"] == "ok" and port(r)["up"]["kernel"] == account(r)["up"]["missing"] > 0 == port(r)["up"]["not_forwarded"]) for n in ("zl4", "nginx")},
    # Loss on the quiet services shows on each, and on no other.
    "C-quiet-loss": ("w2", dict(name="zl4", cond="base", secs=2.0, plant=["loss-down:0.02"]),
                     lambda r: r["status"] == "ok" and all(r["services"][n]["missing"] > 0 for n in ("quiet-tcp", "quiet-udp"))),
    # Replies on the slow path fill the send buffer: the total must hold what the cgroup does not.
    "C-send-queue": ("w2", dict(name="zl4-nocell", cond="sx", secs=3.0),
                     lambda r: r["status"] == "ok" and r["memory"]["peak"] - r["memory"]["at_peak"]["memory"] > 100_000),
    # A changed binary must not run under a pinned name.
    "C-changed-binary": ("w1", dict(name="nginx", kind="udp64", grid=RATE, step=1.0), lambda r: r["status"] == "failed" and "identities.json" in r.get("error", "")),
}


def judge(rows):
    """{case: detected} from kept rows; a case without exactly one row is not detected."""
    by = {}
    for r in rows:
        if r["case"].startswith("C-"):
            by.setdefault(r["case"], []).append(r)

    def one(case, ok):
        try:
            return len(by.get(case, [])) == 1 and bool(ok(by[case][0]))
        except (KeyError, TypeError, IndexError):
            return False
    return {case: one(case, ok) for case, (_, _, ok) in CASES.items()}


def run(session):
    import os, shutil
    import lab, steady
    rows = []
    for case, (w, args, _) in CASES.items():
        args = dict(args)
        if w == "w1":
            args.setdefault("step", 2.0)
        nginx, kept = f"{lab.BIN}/nginx", f"{lab.OUT}/{session}/nginx.kept"
        if case == "C-changed-binary":
            shutil.copy2(nginx, kept)
            with open(nginx, "ab") as f:
                f.write(b"\0")
        try:
            rows.append(getattr(steady, w)(session, case=case, **args))
        finally:
            if os.path.exists(kept):
                os.replace(kept, nginx)
        print("detected" if judge(rows)[case] else "MISSED  ", case, flush=True)
    return all(judge(rows).values())
