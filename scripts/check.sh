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
# Each heavy capacity matrix gets its own Go test clock, not a weaker gate.
python3 - <<'PY'
import json
import subprocess
import sys
from collections import Counter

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


def run_core(selector, exact=None):
    command = test + ["-json", selector, "./internal/core"]
    actions = Counter()
    package_passes = 0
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
                continue
            name, action = event.get("Test"), event.get("Action")
            if not name and action == "pass":
                package_passes += 1
            elif name and action in ("run", "pass", "skip", "fail"):
                top_level = name.partition("/")[0]
                if exact is None:
                    violation |= top_level in matrices
                elif top_level != exact:
                    violation = True
                elif name == exact:
                    actions[action] += 1
        code = process.wait()
    if code:
        raise subprocess.CalledProcessError(code, command)
    if violation or package_passes != 1 or (
        exact is not None and actions != {"run": 1, "pass": 1}
    ):
        sys.exit(f"Unconfirmed Go race execution: {selector}")
    if exact is not None:
        print(f"Confirmed Go race execution once: {core} {exact}", flush=True)


run_core("-skip=^(" + "|".join(matrices) + ")$")
for name in matrices:
    run_core("-run=^" + name + "$", exact=name)
PY

# Portable source/owned-tree checks and compile-only Linux artifacts. The native
# qualification tag is never executed, and no service/account/install runs.
python3 -B scripts/test-native-packages.py
python3 -B scripts/test-package-output-preflight.py
sh packaging/native/linux-systemd/check.sh
