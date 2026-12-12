"""Exercise local retirement after clean EOF without modifying the vendored SMB tree."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = "github.com/go-filesystems/smb"
TEST = "TestOwnedRetirementCleanEOFBeforeRelease"


def main():
    fixture = ROOT / "scripts/testdata/smb/retire_eof_local_test.go"
    target = ROOT / "third_party/smb" / fixture.name
    if os.path.lexists(target):
        raise SystemExit("Refusing to overlay an existing SMB file")
    env = dict(os.environ, GOENV="off", GOWORK="off", GOFLAGS="", CGO_ENABLED="0",
               GOPROXY="off", GOSUMDB="off", GOTELEMETRY="off")
    with tempfile.TemporaryDirectory() as tmp:
        overlay = Path(tmp).resolve() / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {str(target): str(fixture)}}), encoding="utf-8")
        result = subprocess.run(
            ["sh", "scripts/go.sh", "test", "-overlay=" + str(overlay), "-p=1", "-mod=readonly",
             "-buildvcs=false", "-vet=off", "-ldflags=-s -w", "-count=1", "-timeout=20s",
             "-run", "^" + TEST + "$", "-json", PACKAGE],
            cwd=ROOT, env=env, stdout=subprocess.PIPE, text=True,
        )
    # A missing overlay must not pass as a successful package with no tests.
    passed = set()
    for line in result.stdout.splitlines():
        event = json.loads(line)
        if event.get("Package") == PACKAGE:
            if event.get("Action") == "pass":
                passed.add(event.get("Test"))
            if "Output" in event:
                print(event["Output"], end="")
    result.check_returncode()
    if not all(TEST + "/" + mode in passed for mode in ("unacknowledged", "acknowledged", "retry")):
        raise SystemExit("Missing SMB retirement regression results")


if __name__ == "__main__":
    main()
