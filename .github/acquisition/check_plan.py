#!/usr/bin/env python3
"""Run `runner.validate` on a written plan. Pure structural check, no side effects.

Kept as a file rather than inline in the workflow so the very same check can be
run on a developer machine (it is pure and platform independent) against a plan
before travelling to a Linux host.
"""
import argparse
import json
from pathlib import Path
import sys


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path)
    parser.add_argument("--collect", type=Path, default=Path("bench/collect"),
                        help="directory holding runner.py")
    args = parser.parse_args(argv)
    sys.path.insert(0, str(args.collect.resolve()))
    from runner import validate
    plan = json.loads(args.plan.read_text())
    validate(plan)
    row = plan["validation"]["row_specs"][plan["validation"]["row_ordinal"]]
    print("plan accepted by runner.validate()")
    print("  operation      : %s" % plan.get("operation", "capture"))
    print("  contender/slots: %s / %d" % (row["contender"], plan["actors"][0]["slots"]))
    print("  window         : lead %ss + measure %ss + tail %ss <= deadline %ss"
          % (plan["lead_s"], plan["measure_s"], plan["tail_s"],
             row["shape"]["harness_deadline_s"]))
    print("  required keys  : %s" % sorted({r["key"] for r in row["required_evidence"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
