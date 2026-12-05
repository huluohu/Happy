"""Run the native Happy/Chromium rclone copy-and-download lifecycle on disposable owned inputs.

No external endpoints, browser profiles or cloud accounts are used. The
caller supplies a trusted Chromium distribution and matching NSS certutil.
"""
import argparse
import importlib.util
import hashlib
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import sys
import time

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "terminal_check", HERE.parent.parent / "check-local-identity-terminal.py"
)
terminal = importlib.util.module_from_spec(spec)
sys.dont_write_bytecode = True
spec.loader.exec_module(terminal)
HOST = "localhost"
PASSWORD = "synthetic disposable browser operator credential"


def command(*args, **kwargs):
    return subprocess.run(args, check=True, stdin=subprocess.DEVNULL, **kwargs)


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for(test, child, label, log=None, seconds=20):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        status = child.poll()
        if status is not None:
            break
        value = test()
        if value:
            return value
        time.sleep(0.08)
    raise AssertionError(label + " failed: " + (log.read_text()[-2500:] if log else ""))


def stop(child):
    if child is None or child.poll() is not None:
        return
    child.send_signal(signal.SIGTERM)
    try:
        child.wait(timeout=8)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait(timeout=5)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--happy", required=True, type=Path)
    p.add_argument("--chromium", required=True, type=Path)
    p.add_argument("--certutil", required=True, type=Path)
    p.add_argument("--rclone", required=True, type=Path)
    p.add_argument("--rclone-sha", required=True)
    p.add_argument("--screenshot", type=Path)
    args = p.parse_args()
    binary, chromium, certutil = (
        path.resolve(strict=True) for path in (args.happy, args.chromium, args.certutil)
    )
    rclone = args.rclone.resolve(strict=True)
    with rclone.open("rb") as f:
        assert hashlib.file_digest(f, "sha256").hexdigest() == args.rclone_sha, "rclone pin"
    if args.screenshot and args.screenshot.exists():
        raise FileExistsError(args.screenshot)
    with tempfile.TemporaryDirectory(prefix="happy-rclone-browser-owned-") as directory:
        root = Path(directory)
        private = root / "state"
        profile = root / "profile"
        trust = root / ".local" / "share" / "pki" / "nssdb"
        legacy_trust = root / ".pki" / "nssdb"
        for path in (private, profile, trust, legacy_trust):
            path.mkdir(0o700, parents=True)
        terminal.private_json(private / "policy.json", {
            "version": 1, "source": "owned demo", "license": "CC0 synthetic",
            "entries": ["synthetic blocked value"],
        })
        terminal.private_json(private / "input.json", {
            "username": "terminal-owner", "displayName": "Owned rclone browser",
            "newPassword": PASSWORD, "confirmPassword": PASSWORD,
        })
        terminal.ceremony(binary, private, "initialize", True, PASSWORD)
        (private / "input.json").unlink()
        leaf_ext = root / "leaf.ext"
        leaf_ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:" + HOST + "\n")
        log = root / "crypto.log"
        with log.open("w") as output:
            openssl = {"stdout": output, "stderr": output, "cwd": root}
            command("openssl", "req", "-new", "-x509", "-newkey", "ec", "-pkeyopt",
                    "ec_paramgen_curve:P-256", "-noenc", "-subj", "/CN=Owned Happy test CA",
                    "-days", "1", "-addext", "basicConstraints=critical,CA:TRUE",
                    "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                    "-keyout", "ca.key", "-out", "ca.pem", **openssl)
            command("openssl", "req", "-new", "-newkey", "ec", "-pkeyopt",
                    "ec_paramgen_curve:P-256", "-noenc", "-subj", "/CN=" + HOST,
                    "-keyout", "leaf.key", "-out", "leaf.csr", **openssl)
            command("openssl", "x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem",
                    "-CAkey", "ca.key", "-CAcreateserial", "-days", "1",
                    "-extfile", "leaf.ext", "-out", "leaf.pem", **openssl)
        terminal.private_json(private / "tls.json", {
            "certificatePEM": (root / "leaf.pem").read_text(),
            "privateKeyPEM": (root / "leaf.key").read_text(),
        })
        for db_path in (trust, legacy_trust):
            db = "sql:" + str(db_path)
            command(certutil, "-N", "--empty-password", "-d", db)
            command(certutil, "-A", "-d", db, "-n", "Owned Happy test CA", "-t", "C,,", "-i", root / "ca.pem")
        bind = f"127.0.0.1:{port()}"
        origin = f"https://{HOST}:" + bind.split(":")[1]
        environment = {**os.environ, "HOME": str(root), "XDG_CONFIG_HOME": str(root / ".config"), "XDG_DATA_HOME": str(root / ".local" / "share")}
        def start():
            happy_log = root / "happy.log"
            with happy_log.open("ab") as f:
                proc = subprocess.Popen([binary, "--data", private, "--listen", bind,
                    "--management-origin", origin, "--management-tls-input", private / "tls.json",
                    "--rclone-binary", rclone, "--rclone-sha256", args.rclone_sha,
                    "--rclone-provenance", "official-go-sumdb-owned-fixture"], stdout=f, stderr=f,
                    stdin=subprocess.DEVNULL)
            probe = [binary, "--healthcheck", "--listen", bind, "--management-origin", origin,
                     "--management-ca", root / "ca.pem"]
            try:
                wait_for(lambda: subprocess.run(probe, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, timeout=5).returncode == 0, proc, "trusted HTTPS", happy_log)
            except BaseException:
                stop(proc)
                raise
            return proc

        browser = child = happy = None
        try:
            happy = start()
            browser_log = root / "browser.log"
            with browser_log.open("wb") as f:
                browser = subprocess.Popen([chromium, "--remote-debugging-port=0",
                    "--remote-debugging-address=127.0.0.1", "--disable-background-networking",
                    "--disable-component-update",
                    "--window-size=1360,900", "--user-data-dir=" + str(profile), "about:blank"],
                    stdout=f, stderr=f, env=environment, stdin=subprocess.DEVNULL)
            portfile = profile / "DevToolsActivePort"
            def debug_port():
                if portfile.exists():
                    first = portfile.read_text().splitlines()[0]
                    if first.isdigit():
                        return int(first)
                return None
            debug = wait_for(debug_port, browser, "Chromium CDP", browser_log)
            environment.update(HAPPY_RCLONE_BROWSER_ROOT=str(root))
            if args.screenshot:
                environment.update(HAPPY_RCLONE_BROWSER_SCREENSHOT=str(args.screenshot.resolve()))
            test_input = root / "fixture-credential.json"
            terminal.private_json(test_input, {"password": PASSWORD})
            child = subprocess.Popen(["node", HERE / "journey.mjs",
                f"http://127.0.0.1:{debug}", origin, test_input], env=environment,
                stdin=subprocess.DEVNULL)
            wait_for(lambda: (root / "ready").exists(), child, "browser copy and verified download", seconds=55)
            previous = happy.pid
            stop(happy)
            happy = start()
            assert happy.pid != previous, "native process did not restart"
            (root / "restarted").touch(mode=0o600)
            assert child.wait(timeout=75) == 0, "browser lifecycle failed"
        finally:
            for proc in (child, browser, happy):
                stop(proc)
    print("Native HTTPS + actual Chromium + rclone copy/restart/download lifecycle passed")


if __name__ == "__main__":
    main()
