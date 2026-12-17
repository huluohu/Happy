"""Contracts for assembly of a local, offline QNAP trial bundle."""
import hashlib
import importlib.util
import json
import shutil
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
    fixture_archive = FIXTURE.ArchiveContract.make

    def git(self, *args):
        return subprocess.check_output(['git', '-C', str(self.builder), *args],
                                       text=True).strip()

    def make(self, **args):
        args.setdefault('revision', self.revision)
        return self.fixture_archive(**args)

    def setUp(self):
        FIXTURE.ArchiveContract.setUp(self)
        self.output = self.archive.parent / "Happy-QNAP-x86_64-Preview.zip"
        self.builder = self.archive.parent / 'source'
        self.builder.mkdir()
        for relative in ('THIRD_PARTY_NOTICES.md', 'docker/compose/source.yml',
                         'docker/receive-private-file.sh', 'docker/verify-nas-engine.py',
                         'docker/verify-nas-runtime.py', 'docker/verify-restore-mount.py',
                         'docs/password-policy.md', 'scripts/verify-nas-image.py',
                         'scripts/package-nas-trial.py', 'scripts/render-nas-compose.py'):
            target = self.builder / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(SCRIPTS.parent / relative, target)
        self.git('init', '-q')
        self.git('config', 'user.email', 'qnap-fixture@example.invalid')
        self.git('config', 'user.name', 'QNAP fixture')
        self.git('add', '.')
        self.git('commit', '-qm', 'snapshot QNAP package inputs')
        self.revision = self.git('rev-parse', 'HEAD')
        self.tag = 'happy-private:' + self.revision

    def package(self, **overrides):
        args = dict(archive=self.archive, sha256=hashlib.sha256(self.archive.read_bytes()).hexdigest(),
                    image_id=self.id, revision=self.revision, arch="amd64", output=self.output, port=16971)
        args.update(overrides)
        return subprocess.run(
            [sys.executable, "-B", str(self.builder / "scripts/package-nas-trial.py")]
            + [part for key, val in args.items() for part in ("--" + key.replace("_", "-"), str(val))],
            text=True, capture_output=True, timeout=10,
        )

    def test_trial_contains_exact_archive_pinned_yml_and_operator_guidance(self):
        self.make(tags=[self.tag])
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
            self.assertIn(self.tag, yaml)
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
        self.make(tags=[self.tag])
        media = "/share/Happy Trial Media"
        result = self.package(storage_dir=media)
        self.assertEqual(result.returncode, 0, result.stderr)
        expected_yml = subprocess.check_output([
            sys.executable, "-B", str(SCRIPTS / "render-nas-compose.py"),
            "--revision", self.revision, "--arch", "amd64", "--port", "16971", "--storage-dir", media],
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

    def test_generated_storage_import_stops_before_enrollment_on_bad_input(self):
        self.make(tags=[self.tag])
        result = self.package(storage_dir="/share/Happy Trial Media")
        self.assertEqual(result.returncode, 0, result.stderr)
        with zipfile.ZipFile(self.output) as bundle:
            guide = bundle.read("开始.md").decode()
            receiver = bundle.read("docker/receive-private-file.sh").decode()
        block = guide.split("~~~sh\nP=happy-qnap-trial\n", 1)[1].split("\n~~~", 1)[0]
        # Run the shipped commands and receiver, remapping only local fixture
        # paths. The local function receives Compose argv; no Docker socket.
        driver = r"""
P=happy-qnap-trial
docker() {
    [ "$1 $2 $3 $4 $5" = "compose -p happy-qnap-trial -f happy-qnap.yml" ] || return 95
    shift 5
    case "$1:$4" in
        create:*) return 0 ;;
        run:-it) : > enrolled; return 0 ;;
        run:-T) ;;
        *) return 96 ;;
    esac
    [ "$5 $6 $7" = "--entrypoint /bin/sh happy" ] || return 97
    shift 7
    if [ "$1" = -eu ]; then shift; fi
    if [ "$4" = "$truncate" ] && [ -n "$truncate" ]; then
        head -c 8 | /bin/sh "$@"
    else
        /bin/sh "$@"
    fi
}
"""
        names = ("management-tls.json", "management-ca.pem")
        for case in ("ok", "short-tls", "short-ca", "existing-tls", "existing-ca", "oversize"):
            with self.subTest(case=case):
                work = self.archive.parent / case
                private, volume = work / "private", work / "volume"
                (work / "docker").mkdir(parents=True)
                private.mkdir()
                volume.mkdir()
                (work / "docker/receive-private-file.sh").write_text(receiver.replace("/var/lib/happy/", "./volume/"))
                for name in (*names, "password-policy.json"):
                    (private / name).write_bytes(b"synthetic-private-" + name.encode())
                target = names[1] if case.endswith("-ca") else names[0]
                if case.startswith("existing-"):
                    (volume / target).write_bytes(b"retained")
                    old = (volume / target).stat()
                    (volume / "password-policy.json").write_bytes(b"previous")
                if case == "oversize":
                    (private / target).write_bytes(b"x" * (98304 + 1))
                script = block.replace("/your/private", "./private").replace("/var/lib/happy", "./volume")
                truncate = target if case.startswith("short-") else ""
                run = subprocess.run(["/bin/sh", "-c", driver + "\ntruncate=" + truncate + "\n" + script],
                                     cwd=work, stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
                self.assertEqual(run.returncode == 0, case == "ok", run.stderr)
                self.assertEqual((work / "enrolled").exists(), case == "ok")
                self.assertNotIn(b"synthetic-private", run.stdout + run.stderr)
                self.assertFalse(list(volume.glob(".private-*")))
                if case == "ok":
                    for name in names:
                        self.assertEqual((volume / name).read_bytes(), (private / name).read_bytes())
                        self.assertEqual((volume / name).stat().st_mode & 0o777, 0o600)
                elif case.startswith("existing-"):
                    self.assertEqual((volume / target).read_bytes(), b"retained")
                    self.assertEqual((volume / target).stat().st_ino, old.st_ino)
                    self.assertEqual((volume / "password-policy.json").read_bytes(), b"previous")
                else:
                    self.assertFalse((volume / target).exists())

    def test_separate_storage_trial_fails_closed_for_unreviewed_path(self):
        self.make(tags=[self.tag])
        for media in ("", "/tmp/Happy", "/share/../wrong", "/share/Happy${UNSAFE}"):
            with self.subTest(media=media):
                result = self.package(storage_dir=media)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("reviewed Compose", result.stderr)
                self.assertFalse(self.output.exists())

    def test_refuses_untrusted_input_without_creating_trial(self):
        self.make(tags=[self.tag])
        for overrides, reason in ((dict(sha256="f"*64), "SHA-256"),
                                  (dict(arch="arm64"), "platform"),
                                  (dict(port=80), "reviewed Compose")):
            with self.subTest(overrides=overrides):
                result = self.package(**overrides)
                self.assertEqual(result.returncode, 1)
                self.assertIn(reason, result.stderr)
                self.assertFalse(self.output.exists())

    def test_arm64_bundle_is_same_source_and_cannot_be_mislabeled(self):
        self.make(modern=True, tags=[self.tag], arch="arm64")
        denied = self.package(arch="amd64")
        self.assertNotEqual(denied.returncode, 0, denied.stderr)
        self.assertFalse(self.output.exists())
        result = self.package(arch="arm64")
        self.assertEqual(result.returncode, 0, result.stderr)
        with zipfile.ZipFile(self.output) as bundle:
            self.assertEqual(self.archive.read_bytes(), bundle.read("happy-image.tar"))
            yml = bundle.read("happy-qnap.yml").decode()
            self.assertIn("platform: linux/arm64", yml)
            self.assertIn(self.tag, yml)
            manifest = json.loads(bundle.read("manifest.json"))
            self.assertEqual(manifest["platform"], "linux/arm64")
            self.assertEqual(manifest["image_revision"], self.revision)
            self.assertEqual(manifest["package_source_revision"], self.revision)
            self.assertEqual(manifest["image_id"], self.id)
            guide = bundle.read("开始.md").decode()
            self.assertIn("--arch arm64", guide)
            self.assertNotIn("linux/amd64", guide)
            bundled = self.archive.parent / "offline-verifier.py"
            bundled.write_bytes(bundle.read("scripts/verify-nas-image.py"))
            imported = self.archive.parent / "offline-image.tar"
            imported.write_bytes(bundle.read("happy-image.tar"))
            verification = subprocess.run([
                sys.executable, "-B", str(bundled), "--archive", str(imported),
                "--sha256", manifest["image_archive_sha256"], "--image-id", self.id,
                "--revision", self.revision, "--arch", "arm64",
            ], text=True, capture_output=True, timeout=10)
            self.assertEqual(verification.returncode, 0, verification.stderr)
            self.assertEqual(json.loads(verification.stdout)["platform"], "linux/arm64")

    def test_checkout_revision_or_payload_mismatch_refuses_without_output(self):
        self.make(tags=[self.tag])
        changed = self.builder / 'docs/password-policy.md'
        with changed.open('ab') as stream:
            stream.write(b'\nfixture changed instructions\n')
        dirty = self.package()
        self.assertEqual(dirty.returncode, 1, dirty.stderr)
        self.assertIn("source", dirty.stderr)
        self.assertFalse(self.output.exists())
        self.git("update-index", "--assume-unchanged", "docs/password-policy.md")
        self.assertEqual(self.git("status", "--porcelain"), "")
        hidden_drift = self.package()
        self.assertEqual(hidden_drift.returncode, 1, hidden_drift.stderr)
        self.assertIn("committed bytes", hidden_drift.stderr)
        self.assertFalse(self.output.exists())
        self.git("update-index", "--no-assume-unchanged", "docs/password-policy.md")
        self.git('add', 'docs/password-policy.md')
        self.git('commit', '-qm', 'new source package inputs')
        wrong_revision = self.package()
        self.assertEqual(wrong_revision.returncode, 1, wrong_revision.stderr)
        self.assertIn("source", wrong_revision.stderr)
        self.assertFalse(self.output.exists())

    def test_requires_exact_tag_and_never_overwrites_existing_file(self):
        self.make()
        failed = self.package()
        self.assertEqual(failed.returncode, 1)
        self.assertIn("exact local Happy tag", failed.stderr)
        self.assertFalse(self.output.exists())
        self.make(tags=[self.tag])
        self.output.write_bytes(b"keep")
        result = self.package()
        self.assertEqual(result.returncode, 1)
        self.assertIn("new file", result.stderr)
        self.assertEqual(self.output.read_bytes(), b"keep")




if __name__ == "__main__":
    unittest.main()
