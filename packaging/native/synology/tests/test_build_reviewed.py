"""Offline build orchestration: synthetic ELF and Go metadata, no device."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import unittest
from unittest.mock import patch

import test_build_spk as spk

HERE = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("reviewed", HERE/"build-reviewed.py")
BUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BUILD)


class ReviewedBuild(unittest.TestCase):
    def setUp(self):
        fixture = spk.BuildSPK()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        base = fixture.base
        self.exe = base/"happy"
        self.exe.write_bytes(fixture.program)
        self.exe.chmod(0o755)
        self.args = argparse.Namespace(binary=self.exe, icons=fixture.stage, output=base/"Happy.spk",
                                       review=base/"previous"/"review.json", dsm_arch="geminilake")
        BUILD.stage.prepare(argparse.Namespace(
            binary=self.exe, binary_sha256=spk.sha(fixture.program), icons=fixture.stage,
            version="0.1.2-7", minimum_dsm="7.2-72806", dsm_arch="geminilake",
            revision=spk.REV, tree=spk.TREE, output=self.args.review.parent))
        self.args.review_sha256 = spk.sha(self.args.review.read_bytes())
        identity = patch.object(BUILD.native, "source_identity",
                                return_value=dict(sourceCommit=spk.REV, sourceTree=spk.TREE))
        self.identity = identity.start()
        self.addCleanup(identity.stop)
        version = "go"+(BUILD.ROOT/".go-version").read_text().strip()
        output = (f"happy: {version}\n\tpath\thappy.local/happy/cmd/happy\n"
                  "\tbuild\tGOOS=linux\n\tbuild\tGOARCH=amd64\n\tbuild\tGOAMD64=v1\n"
                  "\tbuild\tCGO_ENABLED=0\n\tbuild\tvcs=git\n\tbuild\tvcs.modified=false\n"
                  f"\tbuild\tvcs.revision={spk.REV}\n")
        metadata = patch.object(BUILD.subprocess, "check_output", return_value=output)
        self.metadata = metadata.start()
        self.addCleanup(metadata.stop)

    def test_direct_and_rebuild_outputs_match(self):
        first = BUILD.build(self.args)
        self.assertEqual(first, spk.sha(self.args.output.read_bytes()))
        with self.assertRaises((ValueError, FileExistsError)):
            BUILD.build(self.args)
        self.args.output = self.args.output.with_name("rebuilt.spk")
        self.args.binary = None

        def run(argv, **kwargs):
            self.assertIs(kwargs["stdout"], BUILD.sys.stderr)
            if argv[0] == "sh":
                self.assertEqual(argv[-1], "./cmd/happy")
                self.assertEqual(kwargs["env"]["GOARCH"], "amd64")
                exe = Path(argv[argv.index("-o")+1])
                exe.write_bytes(self.exe.read_bytes())
                exe.chmod(0o755)

        with patch.object(BUILD.subprocess, "run", side_effect=run) as calls:
            self.assertEqual(BUILD.build(self.args), first)
            self.assertEqual(calls.call_count, 3)

    def test_installed_backup_entry_is_pinned_with_its_lifecycle(self):
        BUILD.build(self.args)
        maintenance = self.args.output.parent/"maintenance"
        maintenance.mkdir()
        with tarfile.open(self.args.output, "r:") as outer:
            hook = outer.extractfile("scripts/preupgrade").read()
            with tarfile.open(fileobj=io.BytesIO(outer.extractfile("package.tgz").read()), mode="r:gz") as payload:
                for name in ("lifecycle.py", "backup-pair.py"):
                    member = payload.getmember("share/happy/maintenance/"+name)
                    self.assertTrue(member.isfile())
                    self.assertEqual(member.mode, 0o644)
                    raw = payload.extractfile(member).read()
                    self.assertEqual(raw, (HERE/name).read_bytes())
                    (maintenance/name).write_bytes(raw)
        self.assertIn((maintenance/"lifecycle.py").read_bytes(), hook)
        # Only invoke help; the build host is not a NAS or a package user.
        result = subprocess.run([sys.executable, "-IBS", str(maintenance/"backup-pair.py"), "--help"],
                                capture_output=True, timeout=5, check=True)
        self.assertIn(b"--receipt-sha256", result.stdout)
        original = BUILD.spk.regular_at

        def drift(path, *args, **kwargs):
            raw = original(path, *args, **kwargs)
            return raw+b"# different release\n" if path == HERE/"backup-pair.py" else raw

        self.args.output = self.args.output.with_name("drift.spk")
        with patch.object(BUILD.spk, "regular_at", side_effect=drift), self.assertRaisesRegex(ValueError, "package.tgz"):
            BUILD.build(self.args)
        self.assertFalse(self.args.output.exists())

    def test_installed_setup_commands_share_reviewed_hooks_and_approval(self):
        commands = {"import-password-policy.py": b"import-first-policy",
                    "import-management-tls.py": b"import-initial-tls",
                    "configure-launch.py": b"revoke-manual-start"}
        BUILD.build(self.args)
        folder = self.args.output.parent/"setup"
        folder.mkdir()
        with tarfile.open(self.args.output, "r:") as outer:
            with tarfile.open(fileobj=io.BytesIO(outer.extractfile("package.tgz").read()), mode="r:gz") as payload:
                for name in ("lifecycle.py", *commands):
                    member = payload.getmember("share/happy/maintenance/"+name)
                    self.assertTrue(member.isfile())
                    self.assertEqual(member.mode, 0o644)
                    raw = payload.extractfile(member).read()
                    self.assertEqual(raw, (HERE/name).read_bytes())
                    (folder/name).write_bytes(raw)
        original = BUILD.spk.regular_at
        for name, option in commands.items():
            with self.subTest(command=name):
                result = subprocess.run([sys.executable, "-IBS", str(folder/name), "--help"],
                                        capture_output=True, timeout=5, check=True)
                self.assertIn(option, result.stdout)

                def drift(path, *args, **kwargs):
                    raw = original(path, *args, **kwargs)
                    return raw+b"# changed setup\n" if path == HERE/name else raw

                self.args.output = folder/(name+".spk")
                with patch.object(BUILD.spk, "regular_at", side_effect=drift), self.assertRaisesRegex(
                        ValueError, "package.tgz"):
                    BUILD.build(self.args)
                self.assertFalse(self.args.output.exists())

    def test_readback_requires_exact_opt_in_and_independent_review(self):
        files = ("scripts/export-dsm-folder-copy.py", "scripts/verify-native-folder-copy.py",
                 "packaging/native/synology/backup-pair.py", "docker/cold-storage-pair.py",
                 "docker/restore-cold-volume.py", "docker/stage-cold-restore.py", "docker/verify-cold-backup.py")
        prefix = "share/happy/readback-v1/"
        previous = self.args.review.parent/"stage"
        with tarfile.open(previous/"package.tgz", "r:gz") as payload:
            self.assertFalse(any(name.startswith(prefix) for name in payload.getnames()))
        self.args.stage_readback = True
        with self.assertRaisesRegex(ValueError, "package.tgz"):
            BUILD.build(self.args)
        self.assertFalse(self.args.output.exists())
        planned = previous.parent.parent/"with-readback"
        BUILD.stage.prepare(argparse.Namespace(
            binary=self.exe, binary_sha256=spk.sha(self.exe.read_bytes()), icons=self.args.icons,
            version="0.1.2-7", minimum_dsm="7.2-72806", dsm_arch="geminilake", stage_readback=True,
            revision=spk.REV, tree=spk.TREE, output=planned))
        self.args.review = planned/"review.json"
        self.args.review_sha256 = spk.sha(self.args.review.read_bytes())
        with patch.object(self.args, "stage_readback", False), self.assertRaisesRegex(ValueError, "package.tgz"):
            BUILD.build(self.args)
        original = BUILD.spk.regular_at
        for path in files:
            def drift(name, *args, **kwargs):
                raw = original(name, *args, **kwargs)
                return raw+b"# drift\n" if name == BUILD.ROOT/path else raw
            with self.subTest(path=path), patch.object(BUILD.spk, "regular_at", side_effect=drift), self.assertRaisesRegex(ValueError, "package.tgz"):
                BUILD.build(self.args)
            self.assertFalse(self.args.output.exists())
        BUILD.build(self.args)
        root = planned/"unpacked"
        with tarfile.open(self.args.output, "r:") as outer:
            for name in ("conf/privilege", *("scripts/"+hook for hook in spk.HOOKS)):
                self.assertEqual(outer.extractfile(name).read(), (previous/name).read_bytes())
            with tarfile.open(fileobj=io.BytesIO(outer.extractfile("package.tgz").read()), mode="r:gz") as payload:
                self.assertEqual([name for name in payload.getnames() if name.startswith(prefix)],
                                 [prefix+path for path in files])
                for path in files:
                    member = payload.getmember(prefix+path)
                    self.assertTrue(member.isfile())
                    self.assertEqual((member.mode, member.uid, member.gid), (0o644, 0, 0))
                    raw = payload.extractfile(member).read()
                    self.assertEqual(raw, (BUILD.ROOT/path).read_bytes())
                    (root/path).parent.mkdir(parents=True, exist_ok=True)
                    (root/path).write_bytes(raw)
        result = subprocess.run([sys.executable, "-IBS", str(root/files[0]), "--help"],
                                cwd=root, capture_output=True, timeout=5, check=True)
        self.assertIn(b"--native-readback", result.stdout)
        self.assertFalse(list(root.rglob("__pycache__")))

    def test_independent_pin_target_and_product_required(self):
        with patch.object(self.args, "review_sha256", "0"*64), self.assertRaises(ValueError):
            BUILD.build(self.args)
        with patch.object(self.args, "dsm_arch", "x86_64"), self.assertRaises(ValueError):
            BUILD.build(self.args)
        self.metadata.assert_not_called()
        self.metadata.return_value = self.metadata.return_value.replace("cmd/happy", "cmd/other")
        with self.assertRaises(ValueError):
            BUILD.build(self.args)
        self.assertFalse(self.args.output.exists())

    def test_reviewed_hook_or_source_drift_prevents_output(self):
        raw = json.loads(self.args.review.read_bytes())
        raw["files"]["scripts/postinst"] = "0"*64
        self.args.review.write_text(json.dumps(raw))
        self.args.review_sha256 = spk.sha(self.args.review.read_bytes())
        with self.assertRaises(ValueError):
            BUILD.build(self.args)
        self.identity.return_value = dict(sourceCommit=spk.REV, sourceTree="c"*40)
        with self.assertRaises(ValueError):
            BUILD.build(self.args)
        self.assertFalse(self.args.output.exists())
