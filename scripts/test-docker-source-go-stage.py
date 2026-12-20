#!/usr/bin/env python3
"""Exercise the optional BuildKit shell contract. No Go or builder runs."""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
TAIL = (ROOT / "docker/source-go.Dockerfile.inc").read_text()
BASE = (ROOT / "Dockerfile").read_text()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def block(name):
    return TAIL.split("<<'" + name + "'\n")[1].split("\n" + name + "\n")[0]


# The original RUN body calls this recording function, never a real compiler.
RECORD = r"""
go() {
    printf '%s:%s:%s:%s:%s\n' "$GOPROXY" "$GONOPROXY" "$GOVCS" "$GOSUMDB" "$*" >> calls
    if test "$FAIL" = "$2"; then return 1; fi
    if test "$DRIFT" = "$2"; then printf 'changed\n' >> go.sum; fi
    if test "$1" = build; then
        echo "$GOOS/$GOARCH" > target
        mkdir bin
        echo "non-product fixture" > bin/happy
        chmod 0700 bin/happy
    fi
}
"""


class OptionalGoStage(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.proxy = self.root / ".proxy"
        self.proxy.mkdir()
        self.mod = (ROOT / "go.mod").read_bytes()
        self.sums = (ROOT / "go.sum").read_bytes()
        (self.root / "go.mod").write_bytes(self.mod)
        (self.root / "go.sum").write_bytes(self.sums)
        self.lines = []
        for name, version in re.findall(r"^\t(\S+) (v\S+)", self.mod.decode(), re.M):
            if name in ("github.com/go-filesystems/smb", "github.com/fclairamb/ftpserverlib"):
                continue
            for ext in ("mod", "zip", "info"):
                rel = f"{name}/@v/{version}.{ext}"
                member = self.proxy / rel
                member.parent.mkdir(parents=True, exist_ok=True)
                data = ("fixture:" + rel).encode()
                member.write_bytes(data)
                self.lines.append(sha(data) + "  " + rel + "\n")
        self.assertTrue(self.lines)
        self.env = dict(PATH=os.defpath, FAIL="", DRIFT="", GOPROXY="direct",
                        HAPPY_GO_MOD_SHA256=sha(self.mod), HAPPY_GO_SUM_SHA256=sha(self.sums))
        self.seal(self.lines)

    def seal(self, lines):
        data = "".join(lines).encode()
        (self.proxy / "SHA256SUMS").write_bytes(data)
        self.env["HAPPY_GO_SUMS_SHA256"] = sha(data)

    def invoke(self, arch="amd64", ok=False):
        env = TAIL.split("\nENV ", 1)[1].split("\nRUN ", 1)[0]
        command = RECORD + "\nexport " + env + "\n" + block("HAPPY_DEPS") + "\n" + block("HAPPY_COMPILE")
        result = subprocess.run(["/bin/sh", "-c", command], cwd=self.root, timeout=10,
                                env=dict(self.env, TARGETOS="linux", TARGETARCH=arch),
                                capture_output=True, text=True)
        self.assertEqual(result.returncode == 0, ok, result.stderr)
        log = self.root / "calls"
        return log.read_text().splitlines() if log.exists() else []

    def test_frontend_gate_copies_the_baidu_review_source(self):
        frontend = BASE.split(" AS frontend\n", 1)[1].split("\nFROM ", 1)[0]
        before_tests = frontend.split("npm run test:product", 1)[0]
        rel = "internal/server/regional_assets/workspace.js"
        self.assertTrue((ROOT / rel).is_file())
        self.assertIn(f"\nCOPY {rel} /build/{rel}\n", before_tests)

    def test_linux_bootstrap_is_available_in_both_build_contexts(self):
        ignored = (ROOT / ".dockerignore").read_text().splitlines()
        native = "packaging/native/linux-systemd"
        for parent in ("packaging", "packaging/native", native, native + "/internal"):
            self.assertIn("!" + parent + "/", ignored)
        for relative in ("bootstrap", "internal/native"):
            package = f"{native}/{relative}/"
            self.assertTrue((ROOT / package).is_dir())
            self.assertIn("!" + package, ignored)
            self.assertIn("!" + package + "**", ignored)
            copy = f"\nCOPY {package} {package}\n"
            self.assertIn(copy, BASE.split(" AS source-product\n", 1)[1].split("go build", 1)[0])
            self.assertIn(copy, TAIL.split(" AS source-go-compile\n", 1)[1].split("go build", 1)[0])

    def test_append_only_consumer(self):
        self.assertTrue(BASE.endswith("\n"))
        self.assertIn("AS frontend\n", BASE)
        self.assertIn("AS toolchain\nENV GOTOOLCHAIN=local CGO_ENABLED=0\nWORKDIR /build\n", BASE)
        self.assertIn("\nFROM scratch AS happy-go-input\nFROM toolchain AS source-go-deps\n", TAIL)
        self.assertIn("\nCOPY go.mod go.sum ./\nCOPY third_party/ third_party/\n", TAIL)
        self.assertIn("FROM source-go-deps AS source-go-compile\nCOPY cmd/ cmd/\n"
                      "COPY internal/ internal/\n"
                      "COPY packaging/native/linux-systemd/bootstrap/ packaging/native/linux-systemd/bootstrap/\n"
                      "COPY packaging/native/linux-systemd/internal/native/ packaging/native/linux-systemd/internal/native/\n"
                      "COPY web/embed.go web/embed.go\n"
                      "COPY --from=frontend /build/web/dist web/dist\n", TAIL)
        self.assertEqual(len(re.findall("^RUN ", TAIL, re.M)), 2)
        self.assertEqual(TAIL.count("RUN --network=none "), 2)
        self.assertIn("--mount=type=bind,from=happy-go-input,target=/build/.proxy,ro", TAIL)
        self.assertTrue(TAIL.endswith("FROM scratch AS source-go-binary\nCOPY --from=source-go-compile /build/bin/happy /happy\n"))

    def positive(self, arch):
        trace = self.invoke(arch, ok=True)
        guard = ":none:*:off:sum.golang.org file:///build/.no-sumdb:"
        self.assertEqual(trace, ["file:///build/.proxy" + guard + "mod download",
                                 "file:///build/.proxy" + guard + "mod verify",
                                 "off" + guard + "build -mod=readonly -trimpath -ldflags=-s -w -o bin/happy ./cmd/happy"])
        self.assertEqual((self.root / "target").read_text().strip(), "linux/" + arch)

    def test_x86(self):
        self.positive("amd64")

    def test_arm(self):
        self.positive("arm64")

    def test_bad_root_pin(self):
        self.env["HAPPY_GO_SUMS_SHA256"] = "a" * 64
        self.assertEqual(self.invoke(), [])

    def test_wrong_original_lock(self):
        (self.root / "go.sum").write_bytes(self.sums + b"\n")
        self.assertEqual(self.invoke(), [])

    def test_missing_even_if_resealed(self):
        (self.proxy / self.lines[-1][66:].rstrip()).unlink()
        self.seal(self.lines[:-1])
        self.assertEqual(self.invoke(), [])

    def test_extra(self):
        (self.proxy / "additional").touch()
        self.assertEqual(self.invoke(), [])

    def test_link(self):
        p = self.proxy / self.lines[-1][66:].rstrip()
        target = self.root / "other"
        p.rename(target)
        p.symlink_to(target)
        self.assertEqual(self.invoke(), [])

    def test_changed_info(self):
        (self.proxy / self.lines[-1][66:].rstrip()).write_bytes(b"wrong")
        self.assertEqual(self.invoke(), [])

    def test_empty_named_context(self):
        self.proxy.rename(self.root / "withheld")
        self.proxy.mkdir()
        self.assertEqual(self.invoke(), [])

    def test_verify_failure_never_builds(self):
        self.env["FAIL"] = "verify"
        self.assertEqual(len(self.invoke()), 2)
        self.assertFalse((self.root / "target").exists())

    def test_changed_sum_never_builds(self):
        self.env["DRIFT"] = "download"
        self.assertEqual(len(self.invoke()), 2)
        self.assertFalse((self.root / "target").exists())


if __name__ == "__main__":
    unittest.main()
