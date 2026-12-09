"""Contracts for assembly of a local, offline QNAP trial bundle."""
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest
import zipfile

SCRIPTS = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("verify_fixture", SCRIPTS / "test-verify-nas-image.py")
FIXTURE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FIXTURE)


class PackageNASTrial(unittest.TestCase):
    # Reuse the archive fixture factory, not the verifier's tests.
    make = FIXTURE.ArchiveContract.make
    def setUp(self):
        FIXTURE.ArchiveContract.setUp(self)
        self.output = self.archive.parent / "Happy-QNAP-x86_64-Preview.zip"

    def package(self, **overrides):
        args = dict(archive=self.archive, sha256=hashlib.sha256(self.archive.read_bytes()).hexdigest(),
                    image_id=self.id, revision=FIXTURE.REVISION, arch="amd64", output=self.output, port=16971)
        args.update(overrides)
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPTS / "package-nas-trial.py")]
            + [part for key, val in args.items() for part in ("--" + key.replace("_", "-"), str(val))],
            text=True, capture_output=True, timeout=10,
        )

    def test_trial_contains_exact_archive_pinned_yml_and_operator_guidance(self):
        self.make(tags=[FIXTURE.TAG])
        result = self.package()
        self.assertEqual(result.returncode, 0, result.stderr)
        result_doc = json.loads(result.stdout)
        original = self.output.read_bytes()
        self.assertEqual(hashlib.sha256(original).hexdigest(), result_doc["zip_sha256"])
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o600)
        with zipfile.ZipFile(self.output) as bundle:
            self.assertEqual(bundle.read("happy-image.tar"), self.archive.read_bytes())
            yaml = bundle.read("happy-qnap.yml").decode()
            self.assertIn("127.0.0.1:16971:16971", yaml)
            self.assertIn("pull_policy: never", yaml)
            self.assertIn(FIXTURE.TAG, yaml)
            self.assertNotIn("build:", yaml)
            self.assertNotIn("/var/lib/happy-storage", yaml)
            manifest = json.loads(bundle.read("manifest.json"))
            self.assertEqual(manifest["image_id"], self.id)
            self.assertNotIn("storage", manifest)
            self.assertEqual(manifest["qualification"], "archive-and-config-preflight-only")
            expected = {}
            for line in bundle.read("SHA256SUMS").decode().splitlines():
                digest, name = line.split("  ")
                expected[name] = digest
            self.assertEqual(set(expected), set(bundle.namelist()) - {"SHA256SUMS"})
            for name, digest in expected.items():
                self.assertEqual(hashlib.sha256(bundle.read(name)).hexdigest(), digest)
            self.assertIn("docker/verify-nas-engine.py", bundle.namelist())
            self.assertEqual(manifest["network_scope"], "isolated-trial-only")
            guide = bundle.read("开始.md").decode()
            self.assertIn(chr(96) + "http://127.0.0.1:16971" + chr(96), guide)
            self.assertNotIn("folders-enroll", guide)
            for fragment in ("真机", "28.0.0", "日常局域网隔离", "verify-nas-engine.py"):
                self.assertIn(fragment, guide)
        alternate = self.output.with_name("copy.zip")
        self.assertEqual(self.package(output=alternate).returncode, 0)
        self.assertEqual(alternate.read_bytes(), original)

    def test_separate_storage_trial_packages_exact_reviewed_renderer_output_and_https_guide(self):
        self.make(tags=[FIXTURE.TAG])
        media = "/share/Happy Trial Media"
        result = self.package(storage_dir=media)
        self.assertEqual(result.returncode, 0, result.stderr)
        expected_yml = subprocess.check_output([
            sys.executable, "-B", str(SCRIPTS / "render-nas-compose.py"),
            "--revision", FIXTURE.REVISION, "--arch", "amd64", "--port", "16971", "--storage-dir", media],
            timeout=10)
        with zipfile.ZipFile(self.output) as bundle:
            self.assertEqual(bundle.read("happy-image.tar"), self.archive.read_bytes())
            self.assertEqual(bundle.read("happy-qnap.yml"), expected_yml)
            self.assertIn(b"create_host_path: false", expected_yml)
            self.assertIn(b"target: /var/lib/happy-storage", expected_yml)
            doc = json.loads(bundle.read("manifest.json"))
            self.assertEqual(doc["storage"], {"profile": "separate-files", "directory": media})
            self.assertEqual(doc["qualification"], "archive-and-config-preflight-only")
            self.assertFalse(doc["qnap_hardware_verified"])
            guide = bundle.read("开始.md").decode()
            for expected in (media, "https://localhost:16971", "management-tls.json",
                             "management-ca.pem", "owner-input.json", "folders-enroll",
                             "--media-root=/var/lib/happy-storage", "10001:10001",
                             "172.30.92.0/24", "已有 Docker 网络", "主机路由"):
                self.assertIn(expected, guide)
            self.assertNotIn("http://127.0.0.1:16971", guide)
            self.assertNotIn("privateKeyPEM", " ".join(bundle.namelist()))

    def test_separate_storage_trial_fails_closed_for_unreviewed_path(self):
        self.make(tags=[FIXTURE.TAG])
        for media in ("", "/tmp/Happy", "/share/../wrong", "/share/Happy${UNSAFE}"):
            with self.subTest(media=media):
                result = self.package(storage_dir=media)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("reviewed Compose", result.stderr)
                self.assertFalse(self.output.exists())

    def test_refuses_untrusted_input_without_creating_trial(self):
        self.make(tags=[FIXTURE.TAG])
        for overrides, reason in ((dict(sha256="f"*64), "SHA-256"),
                                  (dict(arch="arm64"), "platform"),
                                  (dict(port=80), "reviewed Compose")):
            with self.subTest(overrides=overrides):
                result = self.package(**overrides)
                self.assertEqual(result.returncode, 1)
                self.assertIn(reason, result.stderr)
                self.assertFalse(self.output.exists())

    def test_requires_exact_tag_and_never_overwrites_existing_file(self):
        self.make()
        failed = self.package()
        self.assertEqual(failed.returncode, 1)
        self.assertIn("exact local Happy tag", failed.stderr)
        self.assertFalse(self.output.exists())
        self.make(tags=[FIXTURE.TAG])
        self.output.write_bytes(b"keep")
        result = self.package()
        self.assertEqual(result.returncode, 1)
        self.assertIn("new file", result.stderr)
        self.assertEqual(self.output.read_bytes(), b"keep")




if __name__ == "__main__":
    unittest.main()
