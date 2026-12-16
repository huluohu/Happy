#!/usr/bin/env python3
"""Run Happy's exact Go race inventory, complete or in fixed hosted lanes."""
import argparse
import json
import re
import subprocess
import sys
from collections import Counter, defaultdict

go = ["sh", "scripts/go.sh"]
test = go + ["test", "-race", "-count=1", "-timeout=20m"]
core = "happy.local/happy/internal/core"
matrices = (
    "TestReserveStopExecutesAll128Transitions",
    "TestBulkStopActual128ReservedTransitions",
)


# Preserve the ordinary shard membership while allocating the two long
# matrices to different runners with smaller ordinary workloads.
ordinary_hosted_shards = ((0,), (1, 3, 5, 6), (2, 4), (7,))
matrix_hosted_lanes = (3, 0)


def run_noncore():
    packages = subprocess.check_output(
        go + ["list", "-race", "./cmd/...", "./internal/...", "./web"], text=True
    ).splitlines()
    if (
        packages.count(core) != 1
        or len(set(packages)) != len(packages)
        or any(not p.startswith("happy.local/happy/") or any(c.isspace() for c in p) for p in packages)
    ):
        sys.exit("Unexpected package inventory for the Go race suite")
    noncore = [p for p in packages if p != core]
    if not noncore:
        sys.exit("Go race suite has no non-core packages")
    subprocess.run(test + noncore, check=True)

def discover_core():
    # Go registers tests, examples and fuzz seeds according to the race build.
    # Benchmarks are deliberately absent: baseline go test never used -bench.
    prefix = r"(?:Test|Example|Fuzz)[A-Za-z0-9_]*"
    listing = subprocess.check_output(
        test + ["-list=^(Test|Example|Fuzz)", "./internal/core"], text=True
    ).splitlines()
    summary = r"ok\s+" + re.escape(core) + r"\s+\d+(?:\.\d+)?s"
    if not listing or not re.fullmatch(summary, listing[-1]):
        sys.exit("Missing Go core test inventory package receipt")
    names = listing[:-1]
    if (
        len(set(names)) != len(names)
        or not all(re.fullmatch(prefix, name) for name in names)
        or not set(matrices).issubset(names)
        or len(names) <= len(matrices)
    ):
        sys.exit("Unexpected Go core test inventory")
    return [name for name in names if name not in matrices]


def run_core(names, label, require_pass=False):
    expected = set(names)
    selector = "-run=^(" + "|".join(names) + ")$"
    command = test + ["-json", selector, "./internal/core"]
    actions = defaultdict(Counter)
    package_actions = Counter()
    violation = False
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as process:
        for line in process.stdout:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                print(line, end="", flush=True)
                violation = True
                continue
            if event.get("Output"):
                print(event["Output"], end="", flush=True)
            if event.get("Package") != core:
                violation |= bool(event.get("Package"))
                continue
            name, action = event.get("Test"), event.get("Action")
            if action in ("start", "run", "pass", "skip", "fail"):
                if not name:
                    package_actions[action] += 1
                else:
                    actions[name][action] += 1
        code = process.wait()
    if code:
        raise subprocess.CalledProcessError(code, command)
    missing = expected.difference(actions)
    wrong = sorted(
        name for name, seen in actions.items()
        if name.partition("/")[0] not in expected
        or (
            seen != {"run": 1, "pass": 1}
            and (require_pass or seen != {"run": 1, "skip": 1})
        )
    )
    if violation or package_actions != {"start": 1, "pass": 1} or missing or wrong:
        sys.exit(f"Unconfirmed Go race execution: {label}; "
                 f"missing={sorted(missing)}; invalid={wrong}; package={dict(package_actions)}")
    print(f"Confirmed Go race execution: {label}; {len(expected)} top-level; "
          f"{len(actions) - len(expected)} subtests; "
          f"{sum(bool(seen['skip']) for seen in actions.values())} skipped", flush=True)


def run_suite(lane=None):
    ordinary = discover_core()
    # Same eight disjoint sets and registration order for local and hosted.
    if len(ordinary) < 8:
        sys.exit("Missing Go core tests for the eight required shards")
    if lane is None:
        indexes, matrix_names = range(8), matrices
    else:
        if (
            len(ordinary_hosted_shards) != 4
            or not all(ordinary_hosted_shards)
            or sorted(i for group in ordinary_hosted_shards for i in group) != list(range(8))
            or len(matrix_hosted_lanes) != len(matrices)
            or len(set(matrix_hosted_lanes)) != len(matrices)
            or any(owner not in range(4) for owner in matrix_hosted_lanes)
        ):
            sys.exit("Unexpected hosted Go race partition")
        indexes = ordinary_hosted_shards[lane]
        matrix_names = [name for name, owner in zip(matrices, matrix_hosted_lanes) if owner == lane]
    for index in indexes:
        run_core(ordinary[index::8], f"core {index + 1}/8")
    for name in matrix_names:
        run_core([name], name, require_pass=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--noncore", action="store_true")
    mode.add_argument("--lane", type=int, choices=range(4))
    args = parser.parse_args(argv)
    if args.lane is None:
        run_noncore()
    if not args.noncore:
        run_suite(args.lane)


if __name__ == "__main__":
    main()
