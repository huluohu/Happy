"""No daemon: exercise the real local context guard with synthetic transport."""
import os
from pathlib import Path
import runpy
import subprocess
import unittest
from unittest.mock import patch

guard = runpy.run_path(str(Path(__file__).resolve().parents[1] / "docker/check-fresh-storage.py"))
socket = "unix:///var/run/docker.sock"
engine = b"local-engine-1"
session = socket + " " + engine.decode() + " owned"


class FreshProject(unittest.TestCase):
    def run_case(self, phase, fault="", token=session):
        calls = []

        def execute(argv, env, timeout):
            self.assertFalse(any(key.startswith(("DOCKER_", "COMPOSE_", "HAPPY_")) for key in env))
            calls.append(argv)
            if argv[:3] == ["docker", "context", "inspect"]:
                return b'"tcp://remote:2376"' if fault == "remote" else b'"unix:///var/run/docker.sock"'
            self.assertEqual(argv[:3], ["docker", "--host", socket])
            args = argv[3:]
            if args[0] == "info":
                if fault == "unknown":
                    return b""
                return b"local-engine-2" if fault == "switch" and len(calls) > 2 else engine
            if args[0] == "ps":
                if args[-1] == "volume=owned_happy_data":
                    return b"other" if fault == "attached" else b""
                self.assertEqual(args, ["ps", "--all", "--quiet", "--filter", "label=com.docker.compose.project=owned"])
                return b"old\n" if fault == "container" else b""
            if args[:2] == ["volume", "ls"]:
                self.assertEqual(args[2:], ["--quiet", "--filter", "name=owned_happy_data"])
                if fault == "error":
                    raise subprocess.CalledProcessError(1, argv)
                return {"exists": b"owned_happy_data\n", "bad": b"???\n"}.get(fault, b"owned_happy_data_2\n")
            self.assertEqual(args, ["volume", "inspect", "--format", guard["FIELDS"], "owned_happy_data"])
            return b"" if fault == "wrong" else b'"owned_happy_data" "local" "local" true "owned" "happy_data" "2026-01-01T00:00:00Z"\n'

        with patch.dict(os.environ, {"DOCKER_HOST": "tcp://remote" if fault == "env" else "",
                                     "DOCKER_CONTEXT": "other" if fault == "context" else "",
                                     "COMPOSE_PROJECT_NAME": "other", "HAPPY_PORT": "1"}, clear=True):
            return guard["verify"]("owned", phase, token, execute)

    def test_guide_guards_actual_import_and_preserves_input(self):
        guide = (Path(__file__).resolve().parents[1] / "docs/docker.md").read_text()
        start = "_happy_split_checked() ("
        wrapper = start + guide.split(start, 1)[1].split("happy_split_prepare &&", 1)[0]
        for name in ("management-tls.json", "management-ca.pem"):
            wrapper = wrapper.replace('< "$dir/' + name + '"', "<<< sample")
            wrapper = wrapper.replace('< "$1/' + name + '"', "<<< sample")
        transport = r"""
        cat() { echo receiver; }
        sha256sum() { echo fake; }
        docker() {
          [[ "$1" == --host && "$2" == unix:///var/run/docker.sock && "$3" == compose ]] || exit 9
          shift 9
          if [[ "$1" == config ]]; then echo '{}'; return "$render"; fi
          if [[ "$phase" == reconcile ]]; then
            if [[ "${11}" == inspect ]]; then read -r status <&3; echo "$status stamp"; return 0; fi
            [[ ${11} == complete ]] || exit 5
            read -r input
            [[ "$input" == sample ]] || exit 6
            echo write
            present=present
            return "$lost"
          fi
          read -r input
          [[ "$input" == sample ]] || exit 4
          if [[ "$phase" == first ]]; then return "$first"; fi
          echo called
        }
        python3() {
          if [[ "$2" == docker/initial-ca-receipt.py ]]; then
            if [[ "$3" == preflight || "$3" == inputs ]]; then echo "tls ca"; return 0; fi
            echo "unix:///var/run/docker.sock engine-1 owned timestamp stamp"
            return "$receipt"
          fi
          if [[ "$2" == docker/check-fresh-storage.py ]]; then
            if [[ "$4" == probe ]]; then echo 'unix:///var/run/docker.sock engine-1 owned'; return 0; fi
            [[ "$5" == "unix:///var/run/docker.sock engine-1 owned"* ]] || exit 6
            if [[ "$4" == record ]]; then echo "$5 timestamp"; return "$record"; fi
            echo unix:///var/run/docker.sock
            return "$guard"
          fi
          read -r line
          [[ "$line" == '{}' ]] || exit 8
          return "$verify"
        }
        PROJECT=owned; PIN=fixture; PAIR_DIR=/fixture; APPROVED_PAIR_SHA256=fixture; SOURCE_COMMIT=fixture
        ARCH=amd64; IMAGE_ID=test; APPROVED_ARCHIVE_SHA256=archive; EXPECTED_STORAGE_DIR=/srv/owned
        render=0;guard=0;verify=0;first=0;record=0;receipt=0;present=missing;lost=0
        """
        for setup, expected, ok in (("receipt=1", b"", False), ("present=present", b"", True),
                                    ("present=other", b"", False), ("present=missing", b"write\n", True),
                                    ("lost=1", b"write\n", False)):
            script = transport + wrapper + "\n" + setup + "\nexec 3<<< \"$present\"$'\\npresent'\nhappy_split_resume_ca /fixture\n"
            result = subprocess.run(["/bin/bash", "-c", script], env={"PATH": "/nonexistent"},
                                    stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
            self.assertEqual((result.stdout, result.returncode == 0), (expected, ok), result.stderr)
        for fault in ("", "render=1", "verify=1", "guard=1", "first=1", "record=1", "skip", "reprobe", "changed"):
            script = transport + wrapper + "\nhappy_split_prepare || exit 8\n"
            if fault != "skip":
                if "=" in fault:
                    script += fault + "\n"
                script += "exec 3<<< $'missing\\nmissing\\npresent'\nhappy_split_initial_tls /fixture >/dev/null\n"
            if fault == "reprobe":
                script += "happy_split_prepare || exit 8\n"
            if fault == "changed":
                script += "happy_split_session=other\n"
            script += "render=0;guard=0;verify=0;echo sample | happy_split run followup\n"
            result = subprocess.run(["/bin/bash", "-c", script], env={"PATH": "/nonexistent"},
                                    stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
            with self.subTest(fault=fault):
                self.assertEqual(result.returncode == 0, not fault, result.stderr)
                self.assertEqual(result.stdout, b"" if fault else b"called\n")

    def test_private_preflight_before_first_run(self):
        from hashlib import sha256
        import sys
        import tempfile
        root = Path(__file__).resolve().parents[1]
        guide = (root / "docs/docker.md").read_text()
        start = "_happy_split_checked() ("
        wrapper = start + guide.split(start, 1)[1].split("happy_split_prepare &&", 1)[0]
        script = wrapper + r"""
        PROJECT=owned; happy_split_session=fixture
        cat() { echo receiver; }
        python3() { "$PY" "$@"; }
        docker() { echo unexpected; exit 99; }
        _happy_split_checked() { echo "$1 ${13}"; return 1; }
        happy_split_initial_tls "$1"
        """

        def attempt(folder, allowed=False):
            result = subprocess.run(["/bin/bash", "-c", script, "--", str(folder)], cwd=root,
                                    env={"PY": sys.executable, "PATH": "/nonexistent"},
                                    stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)
            wanted = "first " + sha256(b"tls").hexdigest() + "\n" if allowed else ""
            self.assertEqual(result.stdout.decode(), wanted, result.stderr)

        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            tls = folder / "management-tls.json"
            ca = folder / "management-ca.pem"
            output = folder / ".happy-initial-ca-owned.json"
            tls.write_bytes(b"tls")
            tls.chmod(0o600)
            attempt(folder)
            ca.write_bytes(b"ca")
            ca.chmod(0o600)
            attempt(folder, True)
            self.assertFalse(output.exists())
            attempt("relative")
            folder.chmod(0o755)
            attempt(folder)
            folder.chmod(0o700)
            ca.chmod(0o644)
            attempt(folder)
            ca.chmod(0o600)
            output.symlink_to("missing")
            attempt(folder)
            output.unlink()
            output.write_bytes(b"keep")
            attempt(folder)
            self.assertEqual(output.read_bytes(), b"keep")
            output.unlink()
            ca.unlink()
            ca.symlink_to(tls)
            attempt(folder)
            ca.unlink()
            ca.touch(mode=0o600)
            attempt(folder)
            with ca.open("wb") as f:
                f.truncate(1048577)
            attempt(folder)

    def test_ca_receipt_and_exclusive_receiver(self):
        import tempfile
        from hashlib import sha256
        root = Path(__file__).resolve().parents[1] / "docker"
        receipt = runpy.run_path(str(root / "initial-ca-receipt.py"))["receipt"]
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            app = folder / "app"
            app.mkdir()
            tls = app / "management-tls.json"
            tls.write_bytes(b"tls")
            tls.chmod(0o600)
            script = (root / "inspect-initial-tls.sh").read_text() + "\n" + (root / "receive-private-file.sh").read_text()
            script = script.replace("/var/lib/happy", str(app)).replace("10001:10001:", f"{os.getuid()}:{os.getgid()}:")
            hashes = [sha256(x).hexdigest() for x in (b"tls", b"ca")]

            def run(action="inspect", stamp="", ok=False):
                proc = subprocess.run(["/bin/sh", "-c", script, "--", action, *hashes, stamp],
                                      input=b"ca", capture_output=True, timeout=5)
                self.assertEqual(proc.returncode == 0, ok, proc.stderr)
                return proc.stdout.decode().strip()

            status, stamp = run(ok=True).split()
            self.assertEqual(status, "missing")
            proof = session + " 2026-01-01T00:00:00Z"
            path = folder / "initial.json"
            selection = ["owned", "image", "pair", "/disk", *hashes]
            self.assertEqual(receipt("save", path, proof, stamp, *selection), proof + " " + stamp)
            self.assertEqual(receipt("read", path, "", "", *selection), proof + " " + stamp)
            with self.assertRaises(ValueError):
                receipt("read", path, "", "", *selection[:-1], "different")
            with self.assertRaises(FileExistsError):
                receipt("save", path, proof, stamp, *selection)
            run("complete", "wrong")
            run("complete", stamp, True)
            self.assertEqual(run(ok=True), "present " + stamp)
            run("complete", stamp)
            (app / "management-ca.pem").write_bytes(b"other")
            run()
            (app / "management-ca.pem").write_bytes(b"ca")
            (app / "state.json").touch()
            run()

    def test_fresh_then_existing(self):
        self.assertEqual(self.run_case("probe", token=""), session)
        self.assertEqual(self.run_case("first"), socket)
        marker = session + " 2026-01-01T00:00:00Z"
        self.assertEqual(self.run_case("record"), marker)
        self.assertEqual(self.run_case("next", token=marker), socket)
        self.assertEqual(self.run_case("reconcile", token=marker), socket)
        for fault in ("container", "attached", "wrong", "remote", "switch"):
            with self.assertRaises(ValueError):
                self.run_case("reconcile", fault, marker)
        with self.assertRaises(ValueError):
            self.run_case("next", token=marker.replace("01T", "02T"))
        with self.assertRaises(ValueError):
            self.run_case("next", token=session)
        for phase in ("probe", "first"):
            for fault in ("container", "exists", "error", "bad", "switch", "remote", "unknown", "env", "context"):
                with self.subTest(phase=phase, fault=fault), self.assertRaises((ValueError, subprocess.CalledProcessError)):
                    self.run_case(phase, fault, "" if phase == "probe" else session)
        for phase in ("first", "next"):
            for token in ("", session + "2", session.replace("engine-1", "engine-2"), session.replace("var", "other")):
                with self.subTest(phase=phase, token=token), self.assertRaises(ValueError):
                    self.run_case(phase, token=token)
        with self.assertRaises(ValueError):
            self.run_case("next", "wrong", marker)


if __name__ == "__main__":
    unittest.main()
