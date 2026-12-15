#!/bin/sh
set -eu
sdk_root=$(sh scripts/go.sh env GOROOT)
unformatted=$("$sdk_root/bin/gofmt" -l cmd internal web/embed.go)
if [ -n "$unformatted" ]; then printf '%s\n' "$unformatted"; exit 1; fi
# Visitor resources are independent of the management bundle, but share its gate.
node scripts/generate-business-auth-theme.mjs --check
node --test scripts/business-auth-theme.test.mjs scripts/business-auth-page.test.mjs scripts/fixture-go-environment.test.cjs
node web/node_modules/prettier/bin/prettier.cjs --check \
  scripts/generate-business-auth-theme.mjs \
  scripts/business-auth-theme.test.mjs scripts/business-auth-page.test.mjs \
  scripts/fixture-go-environment.cjs scripts/fixture-go-environment.test.cjs \
  internal/core/business_auth_ui/page.js internal/core/business_auth_ui/page.css \
  internal/core/business_auth_ui/messages.json internal/core/business_auth_ui/theme-names.generated.json
# Generated CSS is byte-checked above. Go-template HTML is parsed/executed by the
# Go page tests; Prettier's HTML parser does not support its conditional attributes.
(cd web && npm run format && npm run lint && npm run typecheck && npm test && npm run build)
dependencies=$(sh scripts/go.sh list -deps ./cmd/... ./internal/... ./web)
for dependency in $dependencies; do
  case "$dependency" in
    golang.org/x/crypto/openpgp|golang.org/x/crypto/openpgp/*)
      printf '%s\n' 'Unsupported OpenPGP package is forbidden (GO-2026-5932).' >&2
      exit 1
      ;;
  esac
done
sh scripts/go.sh vet ./cmd/... ./internal/... ./web
# Keep the exhaustive core test inventory with bounded per-shard Go test clocks.
python3 - <<'PY'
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


ordinary = discover_core()
# Round-robin in Go's registration order spreads adjacent, related fixtures.
# A bare top-level pattern runs all its subtests (no slash-level filter).
shard_count = min(8, len(ordinary))
for index in range(shard_count):
    run_core(ordinary[index::shard_count], f"core {index + 1}/{shard_count}")
for name in matrices:
    run_core([name], name, require_pass=True)
PY

# Portable source/owned-tree checks and compile-only Linux artifacts. The native
# qualification tag is never executed, and no service/account/install runs.
python3 -B scripts/test-native-packages.py
python3 -B scripts/test-package-output-preflight.py
sh packaging/native/linux-systemd/check.sh
