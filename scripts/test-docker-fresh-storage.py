"""No daemon: exercise the real local context guard with synthetic transport."""
import json
import os
from pathlib import Path
import runpy
import subprocess
import unittest
from unittest.mock import patch

guard = runpy.run_path(str(Path(__file__).resolve().parents[1] / "docker/check-fresh-storage.py"))
socket = "unix:///var/run/docker.sock"
engine = b"local-engine-1"
legacy_session = socket + " " + engine.decode() + " owned"
session = socket + " " + engine.decode() + ":fixture owned:9:2"
image = "sha256:" + "a"*64
picked_image = ("/owned", image, "b"*64)


class FreshProject(unittest.TestCase):
    def run_case(self, phase, fault="", token=session, arch="amd64", **kw):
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
            if args[0] == "image":
                self.assertIsNotNone(arch)
                self.assertEqual(args, ["image", "inspect", "--format", guard["IMAGE_FIELDS"], image])
                if fault == "missing":
                    raise subprocess.CalledProcessError(1, argv)
                if fault == "timeout":
                    raise subprocess.TimeoutExpired(argv, timeout)
                fields = [image, "10001:10001", "linux", "arm64" if fault == "arm" else "amd64",
                          ["/usr/local/bin/happy"]]
                for i, bad in enumerate(("sha256:" + "c"*64, "0:0", "windows", "arm64", ["/elsewhere"])):
                    if fault == f"field-{i}":
                        fields[i] = bad
                raw = json.dumps(fields).encode() + b"\n"
                return {"empty": b"", "invalid": b"{", "multiple": raw + raw,
                        "oversize": raw + b" "*4096, "nested": json.dumps([fields]).encode()}.get(fault, raw)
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
            if kw:
                return guard["verify"]("owned", phase, token, execute, arch=arch, **kw)
            with patch.dict(guard["verify"].__globals__, media_selection=lambda *_: ("fixture", "9:2")):
                return guard["verify"]("owned", phase, token, execute, arch=arch, selection=picked_image)

    def test_image_must_be_visible_on_the_selected_engine(self):
        marker = session + " 2026-01-01T00:00:00Z"
        self.assertEqual(self.run_case("probe", "missing", "", arch=None), session)
        self.assertEqual(self.run_case("first", "arm", arch="arm64"), socket)
        for phase, token in (("probe", ""), ("first", session), ("record", session),
                             ("next", marker), ("reconcile", marker)):
            for fault in ("missing", "timeout", "empty", "invalid", "multiple", "oversize", "nested",
                          "field-0", "field-1", "field-2", "field-3", "field-4", "switch"):
                with self.subTest(phase=phase, fault=fault), self.assertRaises((ValueError, subprocess.SubprocessError)):
                    self.run_case(phase, fault, token)
            for arch in ("", "x86_64", "linux/amd64", "arm64", None):
                if phase != "probe" or arch is not None:
                    with self.subTest(phase=phase, arch=arch), self.assertRaises(ValueError):
                        self.run_case(phase, token=token, arch=arch)

    def test_legacy_invocation_is_not_readiness(self):
        import sys
        for phase in ("first", "record", "next", "reconcile"):
            result = subprocess.run([sys.executable, "-IB", guard["__file__"], "owned", phase, session,
                                     *picked_image], env={"PATH": "/nonexistent"}, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b"")
            self.assertIn(b"--inspect-before-load", result.stderr)
            self.assertIn(b"architecture", result.stderr)

    def test_bound_project_and_media(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            media = Path(tmp) / "files"
            media.mkdir(mode=0o700)
            picked = (str(media), "sha256:" + "a"*64, "b"*64)
            # Use the fixture owner's real dev, inode and mount ID, replacing
            # only the UID-specific 10001:10001 policy for this unprivileged runner.
            def owned(path):
                st = os.stat(path, follow_symlinks=False)
                if path != os.path.realpath(path) or st.st_mode & 0o777 != 0o700:
                    raise ValueError("not private")
                return st.st_dev, st.st_ino

            with patch.dict(guard["storage"], host_identity=owned):
                for ref in ("happy:latest", "sha256:abcd", "a"*64, "sha256:" + "A"*64):
                    with self.assertRaises(ValueError):
                        self.run_case("probe", token="", selection=(picked[0], ref, picked[2]))
                start = self.run_case("probe", token="", selection=picked)
                self.assertEqual(self.run_case("first", token=start, selection=picked), socket)
                proof = self.run_case("record", token=start, selection=picked)
                self.assertEqual(self.run_case("next", token=proof, selection=picked), socket)
                media.rename(Path(tmp) / "old")
                media.mkdir(mode=0o700)
                for phase in ("first", "record", "next", "reconcile"):
                    with self.assertRaises(ValueError):
                        self.run_case(phase, token=start if phase in ("first", "record") else proof,
                                      selection=picked)
                media.rmdir()
                (Path(tmp) / "old").rename(media)
                for change in ((str(media), "sha256:" + "c"*64, picked[2]),
                               (str(media), picked[1], "c"*64)):
                    with self.assertRaises(ValueError):
                        self.run_case("next", token=proof, selection=change)
                with self.assertRaises(ValueError):
                    self.run_case("next", token=legacy_session + " 2026-01-01T00:00:00Z", selection=picked)
                # A remount may preserve st_dev and inode; require mount evidence.
                fdinfo = Path.read_text
                def changed(path, *args, **kwargs):
                    if str(path).startswith("/proc/self/fdinfo/"):
                        return "mnt_id: 999999999999\n"
                    return fdinfo(path, *args, **kwargs)
                with patch.object(Path, "read_text", changed), self.assertRaises(ValueError):
                    self.run_case("next", token=proof, selection=picked)
                media.chmod(0o755)
                with self.assertRaises(ValueError):
                    self.run_case("next", token=proof, selection=picked)

    def test_guide_guards_actual_import_and_preserves_input(self):
        guide = (Path(__file__).resolve().parents[1] / "docs/docker-advanced.md").read_text()
        start = "_happy_split_checked() ("
        wrapper = start + guide.split(start, 1)[1].split("\nhappy_split_prepare\n```", 1)[0]
        for name in ("management-tls.json", "management-ca.pem"):
            wrapper = wrapper.replace('< "$dir/' + name + '"', "<<< sample")
            wrapper = wrapper.replace('< "$1/' + name + '"', "<<< sample")
        self.assertNotIn("/your/private", wrapper)
        transport = r"""
        cat() { echo receiver; }
        sha256sum() { echo fake; }
        docker() {
          [[ "$1" == --host && "$2" == unix:///var/run/docker.sock && "$3" == compose ]] || exit 9
          shift 9
          if [[ "$1" == config ]]; then echo '{}'; return "$render"; fi
          if [[ "$phase" == next && "${11}" == verify-* ]]; then
            [[ "${14}" == stamp && "${15}" == 9:2 ]] || exit 5
            [[ "${11}" == "${required:-verify-next}" ]] || exit 7
            return "$roots"
          fi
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
          if [[ "$phase" == first ]]; then echo 9:1; return "$first"; fi
          echo called
        }
        python3() {
          if [[ "$2" == docker/initial-ca-receipt.py ]]; then
            if [[ "$3" == preflight || "$3" == inputs ]]; then echo "tls ca"; return 0; fi
            echo "unix:///var/run/docker.sock engine-1 owned:9:2 timestamp stamp"
            return "$receipt"
          fi
          if [[ "$2" == docker/check-fresh-storage.py ]]; then
            [[ "$9" == amd64 ]] || exit 12
            if [[ "$4" == probe ]]; then echo 'unix:///var/run/docker.sock engine-1 owned:9:2'; return 0; fi
            [[ "$5" == "unix:///var/run/docker.sock engine-1 owned:9:2"* ]] || exit 6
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
        roots=0;render=0;guard=0;verify=0;first=0;record=0;receipt=0;present=missing;lost=0
        """
        for setup, expected, ok in (("receipt=1", b"", False), ("present=present", b"", True),
                                    ("present=other", b"", False), ("present=missing", b"write\n", True),
                                    ("lost=1", b"write\n", False)):
            script = transport + wrapper + "\n" + setup + "\nexec 3<<< \"$present\"$'\\npresent'\nhappy_split_resume_ca /fixture\n"
            result = subprocess.run(["/bin/bash", "-c", script], env={"PATH": "/nonexistent"},
                                    stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
            self.assertEqual((result.stdout, result.returncode == 0), (expected, ok), result.stderr)
        for required, target in (("verify-policy", "run -- password-policy.json"),
                                 ("verify-owner", "run -it happy -identity-action initialize-interactive")):
            script = transport + wrapper + "\nhappy_split_prepare || exit 8\n"
            script += "exec 3<<< $'missing\\nmissing\\npresent'\nhappy_split_initial_tls /fixture >/dev/null || exit 8\n"
            script += "required=" + required + ";echo sample | happy_split " + target
            result = subprocess.run(["/bin/bash", "-c", script], env={"PATH": "/nonexistent"},
                                    stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
            self.assertEqual((result.returncode, result.stdout), (0, b"called\n"), result.stderr)
        for fault in ("", "roots=1", "render=1", "verify=1", "guard=1", "first=1", "record=1", "skip", "reprobe", "changed"):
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
        guide = (root / "docs/docker-advanced.md").read_text()
        start = "_happy_split_checked() ("
        wrapper = start + guide.split(start, 1)[1].split("\nhappy_split_prepare\n```", 1)[0]
        script = wrapper + r"""
        PROJECT=owned; happy_split_session=fixture
        cat() { echo receiver; }
        python3() { "$PY" "$@"; }
        docker() { echo unexpected; exit 99; }
        _happy_split_checked() { echo "$1 ${13}" >&3; return 1; }
        exec 3>&1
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
            app.mkdir(mode=0o700)
            media = folder / "media"
            media.mkdir(mode=0o700)
            def identity(p):
                return f"{p.stat().st_dev}:{p.stat().st_ino}"
            tls = app / "management-tls.json"
            script = (root / "inspect-initial-tls.sh").read_text() + "\n" + (root / "receive-private-file.sh").read_text()
            script = script.replace("/var/lib/happy-storage", str(media))
            script = script.replace("/var/lib/happy", str(app)).replace("10001:10001:", f"{os.getuid()}:{os.getgid()}:")
            hashes = [sha256(x).hexdigest() for x in (b"tls", b"ca")]

            def run(action="inspect", stamp="", ok=False, selected=None):
                proc = subprocess.run(["/bin/sh", "-c", script, "--", action, *hashes, stamp, selected or identity(media)],
                                      input=b"ca", capture_output=True, timeout=5)
                self.assertEqual(proc.returncode == 0, ok, proc.stderr)
                return proc.stdout.decode().strip()

            def initial(selected, ok):
                proc = subprocess.run(["/bin/sh", "-c", script, "--", "management-tls.json",
                                       hashes[0], "", "", selected], input=b"tls", capture_output=True)
                self.assertEqual(proc.returncode == 0, ok, proc.stderr)
                if ok:
                    self.assertEqual(proc.stdout.decode().strip(), identity(app))

            initial(identity(app), False)
            self.assertFalse(tls.exists())
            initial(identity(media), True)
            initial(identity(media), False)
            run(stamp="wrong-root")
            status, stamp = run(stamp=identity(app), ok=True).split()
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
            run("verify-policy", stamp, True)
            run("verify-owner", stamp)
            policy = app / "password-policy.json"
            policy.write_bytes(b"policy")
            policy.chmod(0o600)
            run("verify-policy", stamp)
            run("verify-owner", stamp, True)
            (app / "partial-state").touch()
            run("verify-owner", stamp)
            (app / "partial-state").unlink()
            policy.unlink()
            old = identity(media)
            media.rename(folder / "retired")
            media.mkdir(mode=0o700)
            run("verify-next", stamp, selected=old)
            run("verify-next", stamp)
            media.rmdir()
            (folder / "retired").rename(media)
            app.rename(folder / "retired-app")
            app.mkdir(mode=0o700)
            for name in ("management-tls.json", "management-ca.pem"):
                (folder / "retired-app" / name).rename(app / name)
            run("verify-next", stamp)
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
