"""Controlled command/fixture checks, not a real Docker or NAS run."""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

HELPER = Path(__file__).with_name("export-nas-image.py")
REV = "a" * 40
TAG = "happy-private:" + REV
FAKE = '''#!/usr/bin/env python3
import json, os, shutil, sys
from pathlib import Path
args = sys.argv[1:]
log = Path(os.environ["COMMAND_LOG"])
with log.open("a") as f:
    f.write(json.dumps(args) + "\\n")
mode = os.environ["DOCKER_TEST_MODE"]
if args[:2] == ["context", "inspect"]:
    if mode == "remote-context":
        print(json.dumps("tcp://owned-fixture.invalid:2375"))
    else:
        print(json.dumps(os.environ["FIXTURE_SOCKET"]))
    sys.exit(0)
if len(args) < 4 or args[:2] != ["--host", os.environ["FIXTURE_SOCKET"]]:
    sys.exit(85)
if any(os.environ.get(k) for k in ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS_VERIFY")):
    sys.exit(86)
args = args[2:]
if args[:2] == ["image", "inspect"]:
    count = sum(json.loads(line)[2:4] == ["image", "inspect"] for line in log.read_text().splitlines())
    expected = os.environ["IMAGE"]
    if mode == "retag" and count > 1:
        expected = "sha256:" + "f" * 64
    print(json.dumps([{"Id": expected, "Os": "linux",
          "Architecture": "amd64" if mode == "wrong-arch" else "arm64",
          "Config": {"Labels": {"org.opencontainers.image.revision": "a" * 40}}}]))
elif args[:2] == ["image", "save"]:
    dest = Path(args[args.index("--output") + 1])
    source = os.environ["OCI" if mode == "oci" else "TAR"]
    shutil.copyfile(source, dest)
    if mode == "save-failure":
        sys.exit(83)
    if mode == "socket-changed":
        Path(os.environ["FIXTURE_SOCKET"].removeprefix("unix://")).unlink()
else:
    sys.exit(84)
'''


# Model only the fixture socket metadata: CI need not have permission to bind
# sockets and no client connects, even when the fake CLI records a save.
LAUNCH = """import os, runpy, sys
from pathlib import Path
source = sys.argv.pop(1)
entry = runpy.run_path(source)
env = entry["local_docker"].__globals__
original = env["socket_identity"]
fixture = Path(os.environ["FIXTURE_SOCKET"].removeprefix("unix://"))
def socket_identity(path):
    if path == fixture:
        st = path.lstat()
        return st.st_dev, st.st_ino
    return original(path)
env["socket_identity"] = socket_identity
entry["main"]()
"""


class ExportContract(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.out = self.root / "output"
        self.log = self.root / "calls.jsonl"
        self.source = self.root / "archive.tar"
        self.oci = self.root / "oci.tar"
        self.socket_file = self.root / "desktop-like-unix.sock"
        self.socket_file.write_bytes(b"isolated Unix endpoint metadata fixture")
        self.endpoint = "unix://" + str(self.socket_file)
        docker = self.root / "docker"
        docker.write_text(FAKE)
        docker.chmod(0o700)
        conf = json.dumps({
            "os": "linux", "architecture": "arm64",
            "config": {"Labels": {"org.opencontainers.image.revision": REV}},
            "rootfs": {"type": "layers", "diff_ids": ["sha256:" + hashlib.sha256(b"owned mock layer").hexdigest()]},
        }).encode()
        self.id = "sha256:" + hashlib.sha256(conf).hexdigest()
        config = self.id[7:] + ".json"
        for path, manifest in ((self.source, True), (self.oci, False)):
            files = {config: conf, "layer/layer.tar": b"owned mock layer"}
            if manifest:
                files["manifest.json"] = json.dumps(
                    [{"Config": config, "Layers": ["layer/layer.tar"], "RepoTags": [TAG]}]).encode()
            else:
                files["index.json"], files["oci-layout"] = b'{}', b'{}'
            with tarfile.open(path, "w") as tar:
                for name, data in files.items():
                    member = tarfile.TarInfo(name)
                    member.size = len(data)
                    tar.addfile(member, io.BytesIO(data))

    def export(self, mode="", *flags, out=None, docker_env=None):
        env = dict(os.environ, PATH=str(self.root) + os.pathsep + os.environ["PATH"],
                   DOCKER_TEST_MODE=mode, COMMAND_LOG=str(self.log), IMAGE=self.id,
                   TAR=str(self.source), OCI=str(self.oci), FIXTURE_SOCKET=self.endpoint)
        for key in ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH"):
            env.pop(key, None)
        env.update(docker_env or {})
        command = [sys.executable, "-B", "-c", LAUNCH, str(HELPER.resolve()), "--arch", "arm64",
                   "--revision", REV, "--image-id", self.id, "--output", str(out or self.out), *flags]
        return subprocess.run(command, text=True, capture_output=True, env=env, timeout=20)

    def commands(self):
        return list(map(json.loads,self.log.read_text().splitlines())) if self.log.exists() else []

    def test_current_export_gates_exact_tag_platform_digest_and_files(self):
        got = self.export()
        self.assertEqual(got.returncode, 0, got.stderr)
        calls = self.commands()
        self.assertEqual(len(calls), 4)
        self.assertEqual(calls[0][:2], ["context", "inspect"])
        self.assertEqual(calls[1], ["--host", self.endpoint, "image", "inspect", TAG])
        self.assertEqual(calls[3], calls[1])
        self.assertEqual(calls[2][:6], ["--host", self.endpoint, "image", "save", "--platform", "linux/arm64"])
        self.assertEqual(calls[2][-1], TAG)
        self.assertEqual({p.name for p in self.out.iterdir()}, {"happy-image.tar", "export.json"})
        result = json.loads((self.out / "export.json").read_text())
        self.assertEqual(result["image_id"], self.id)
        self.assertEqual(result["repo_tags"], [TAG])
        self.assertEqual(result["archive_sha256"], hashlib.sha256(self.source.read_bytes()).hexdigest())
        self.assertEqual(result["status"], "archive-preflight-only")
        self.assertEqual(result["docker_transport"], "local-unix")
        self.assertNotIn(str(self.socket_file), json.dumps(result))
        self.assertNotIn("docker_endpoint", result)

    def test_explicit_remote_host_never_queries_or_exports_image(self):
        got = self.export(docker_env={"DOCKER_HOST": "ssh://owned-fixture.invalid"})
        self.assertEqual(got.returncode, 1, got.stderr)
        self.assertEqual(self.commands(), [])
        self.assertFalse(self.out.exists())

    def test_explicit_local_socket_and_named_local_context(self):
        alias = self.root / "rootless-socket-link"
        alias.symlink_to(self.socket_file)
        for options, length in (({"DOCKER_HOST": self.endpoint}, 3),
                                ({"DOCKER_HOST": "unix://" + str(alias)}, 3),
                                ({"DOCKER_CONTEXT": "desktop+owned"}, 4)):
            with self.subTest(options=options):
                result = self.export(docker_env={**options, "DOCKER_TLS_VERIFY": "1"})
                self.assertEqual(result.returncode, 0, result.stderr)
                calls = self.commands()
                self.assertEqual(len(calls), length)
                if length == 4:
                    self.assertEqual(calls[0][-1], "desktop+owned")
                self.assertTrue(all(c[:2] == ["--host", self.endpoint] for c in calls[-3:]))
                for p in self.out.iterdir():
                    p.unlink()
                self.out.rmdir()
                self.log.unlink()

    def test_ambiguous_and_non_socket_endpoints_refuse_without_image_calls(self):
        for settings in ({"DOCKER_HOST": self.endpoint, "DOCKER_CONTEXT": "desktop+owned"},
                         {"DOCKER_HOST": "unix://" + str(self.source)}):
            with self.subTest(settings=settings):
                result = self.export(docker_env=settings)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(self.commands(), [])
                self.assertFalse(self.out.exists())
        result = self.export("remote-context")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(len(self.commands()), 1)
        self.assertEqual(self.commands()[0][:2], ["context", "inspect"])
        self.assertFalse(self.out.exists())

    def test_legacy_is_explicit_and_still_checks_archive(self):
        got = self.export("", "--legacy-single-platform")
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertNotIn("--platform", self.commands()[2])
        self.assertTrue((self.out / "export.json").is_file())

    def test_oci_or_failed_export_never_leaves_a_bundle(self):
        for mode in ("oci", "save-failure", "socket-changed"):
            with self.subTest(mode=mode):
                self.assertEqual(self.export(mode).returncode, 1)
                self.assertFalse(self.out.exists())

    def test_no_save_on_wrong_platform_and_no_output_after_retag(self):
        self.assertEqual(self.export("wrong-arch").returncode, 1)
        self.assertEqual(len(self.commands()), 2)
        self.log.unlink()
        self.assertEqual(self.export("retag").returncode, 1)
        self.assertFalse(self.out.exists())

    def test_existing_or_symlink_output_is_never_replaced(self):
        self.out.mkdir()
        sentinel = self.out / "sentinel"
        sentinel.write_text("keep")
        self.assertEqual(self.export().returncode, 1)
        self.assertEqual(sentinel.read_text(), "keep")
        link = self.root / "link"
        link.symlink_to(self.out, target_is_directory=True)
        self.assertEqual(self.export(out=link / "child").returncode, 1)
        self.assertEqual(self.commands(), [])


if __name__ == "__main__":
    unittest.main()
