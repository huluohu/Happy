"""Disposable native controlling-terminal check; never accepts real inputs.

Uses only stdlib and the caller's locally built Happy binary. pty.fork creates
the test's own controlling terminal; no user Terminal window is accessed.
"""

import argparse
import errno
import json
import os
from pathlib import Path
import pty
import select
import signal
import tempfile
import time


def private_json(path, value):
    descriptor = os.open(path, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
    with os.fdopen(descriptor, "w") as output:
        json.dump(value, output)


def ceremony(binary, root, action, confirm, secret, denied=False):
    arguments = [str(binary), "-data", str(root), "-identity-action", action,
                 "-identity-input", str(root / "input.json"),
                 "-password-policy", str(root / "policy.json")]
    child, descriptor = pty.fork()
    if child == 0:
        os.execv(str(binary), arguments)
    output = bytearray()
    parsed = 0
    approved = False
    plan = None
    receipt = None
    deadline = time.monotonic() + 20
    status = None
    try:
        while time.monotonic() < deadline:
            if select.select([descriptor], [], [], 0.2)[0]:
                try:
                    chunk = os.read(descriptor, 4096)
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
                    break
                if not chunk:
                    break
                output.extend(chunk)
                assert len(output) <= 65536, "unbounded CLI output"
                lines = output.split(b"\n")
                for line in lines[parsed:-1]:
                    parsed += 1
                    if not line.startswith(b"{"):
                        continue
                    value = json.loads(line)
                    if "plan" in value:
                        plan = value["plan"]
                        assert plan["operation"] == "identity.local_" + action
                        assert plan["after"]["username"] == "terminal-owner"
                    if "job" in value:
                        receipt = value["job"]
                # Wait for the actual fixed controlling-terminal prompt, not
                # merely stdout. The test sends one exact public review ID.
                if plan and not approved and b"Type the exact plan ID" in output:
                    os.write(descriptor, ((plan["id"] if confirm else "cancel") + "\n").encode())
                    approved = True
            if status is None:
                finished, code = os.waitpid(child, os.WNOHANG)
                if finished:
                    status = code
        if status is None:
            for _ in range(20):
                finished, code = os.waitpid(child, os.WNOHANG)
                if finished:
                    status = code
                    break
                time.sleep(0.05)
        assert status is not None, "controlling-terminal command timed out"
        if denied:
            assert not approved and plan is None and receipt is None, "unqualified action reached review"
            assert os.waitstatus_to_exitcode(status) != 0, "unqualified recovery succeeded"
            assert b"local_recovery_authorization_required" in output, "wrong refusal"
            assert secret.encode() not in output and b"argon2id" not in output, "private output"
            return
        assert approved, "no real terminal review was observed"
        assert secret.encode() not in output and b"argon2id" not in output, "private material in CLI output"
        if confirm:
            assert os.waitstatus_to_exitcode(status) == 0, "confirmed CLI failed: " + output.decode(errors="replace")[-300:]
            assert receipt and receipt["status"] == "succeeded", "missing committed receipt"
        else:
            assert os.waitstatus_to_exitcode(status) != 0, "cancel executed"
            assert receipt is None, "cancel produced a receipt"
    finally:
        os.close(descriptor)
        if status is None:
            os.kill(child, signal.SIGKILL)
            os.waitpid(child, 0)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    binary = parser.parse_args().binary.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="happy-terminal-check-") as directory:
        root = Path(directory)
        os.chmod(root, 0o700)
        private_json(root / "policy.json", {"version": 1, "source": "synthetic terminal test",
                     "license": "CC0 test data", "entries": ["synthetic denied sample value"]})
        first = "synthetic first controlling terminal phrase"
        private_json(root / "input.json", {"username": "terminal-owner", "displayName": "Synthetic terminal owner",
                     "newPassword": first, "confirmPassword": first})
        ceremony(binary, root, "initialize", False, first)
        assert not (root / "state.json").exists(), "cancel wrote state"
        assert not (root / "state.json.identity-required").exists(), "cancel wrote marker"
        ceremony(binary, root, "initialize", True, first)
        initial = json.loads((root / "state.json").read_text())
        replacement = "synthetic recovered controlling terminal phrase"
        private_json(root / "input.json", {"username": "terminal-owner", "newPassword": replacement,
                     "confirmPassword": replacement})
        before = {p.name: p.read_bytes() for p in root.iterdir() if p.is_file()}
        ceremony(binary, root, "recover", True, replacement, denied=True)
        ceremony(binary, root, "resume", True, replacement, denied=True)
        assert before == {p.name: p.read_bytes() for p in root.iterdir() if p.is_file()}, "refusal changed private data"
        assert json.loads((root / "state.json").read_text()) == initial
        assert not (root / "access-token").exists(), "local command created bootstrap fallback"
    print("Native controlling-terminal cancel/initialize and recover/resume refusal passed; synthetic data removed; no secret output.")


if __name__ == "__main__":
    main()
