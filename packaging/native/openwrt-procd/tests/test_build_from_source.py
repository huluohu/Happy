import importlib.util
from pathlib import Path
import subprocess
import unittest
from unittest import mock

entry_path = Path(__file__).resolve().parents[1] / "build-from-source.py"
spec = importlib.util.spec_from_file_location("happy_openwrt_build", entry_path)
entry = importlib.util.module_from_spec(spec)
spec.loader.exec_module(entry)


class SourceBuild(unittest.TestCase):
    def setUp(self):
        self.output = Path("/owned/output/happy.tar.gz")
        self.binary = Path("/owned/output/.scratch/happy")
        self.archive = self.binary.with_name("stage.tar.gz")
        self.source = {"sourceCommit": "a" * 40}
        self.addCleanup(mock.patch.stopall)
        self.source_read = mock.patch.object(entry.native, "source_identity", return_value=self.source).start()
        self.occupied = mock.patch.object(entry.os.path, "lexists", return_value=False).start()
        self.tmp = mock.patch.object(entry.tempfile, "TemporaryDirectory").start()
        self.tmp.return_value.__enter__.return_value = str(self.binary.parent)
        self.run = mock.patch.object(entry.subprocess, "run").start()
        self.digest = mock.patch.object(entry.native, "digest", return_value="b" * 64).start()
        self.metadata = mock.patch.object(entry.native, "build_metadata").start()
        self.stage = mock.patch.object(entry.stage, "build").start()
        self.publish = mock.patch.object(entry.os, "link").start()

    def test_each_target_builds_locked_frontend_before_pinned_product_and_stages_it(self):
        for arch, flag, isa in (("amd64", "GOAMD64", "v1"), ("arm64", "GOARM64", "v8.0")):
            with self.subTest(arch=arch):
                self.run.reset_mock()
                target = "linux-" + arch
                entry.build(target, self.output)
                calls = self.run.call_args_list
                self.assertEqual(len(calls), 3)
                self.assertEqual(calls[:2], [
                    mock.call(["npm", "ci", "--ignore-scripts"], cwd=entry.ROOT / "web", check=True),
                    mock.call(["npm", "run", "build"], cwd=entry.ROOT / "web", check=True),
                ])
                self.assertEqual(calls[2].args[0], ["sh", "scripts/go.sh", "build", "-trimpath",
                    "-buildvcs=true", "-ldflags", "-s -w", "-o", str(self.binary), "./cmd/happy"])
                environment = calls[2].kwargs["env"]
                self.assertEqual((environment["GOOS"], environment["GOARCH"],
                                  environment["CGO_ENABLED"], environment[flag]), ("linux", arch, "0", isa))
                self.metadata.assert_called_with(self.binary, "linux", arch, self.source, "product")
                self.stage.assert_called_with(self.binary, "b" * 64, target, self.archive)
                self.publish.assert_called_with(self.archive, self.output)

    def test_dirty_final_source_does_not_publish_archive(self):
        self.source_read.side_effect = [self.source, {"sourceCommit": "c" * 40}]
        with self.assertRaisesRegex(ValueError, "Source changed"):
            entry.build("linux-arm64", self.output)
        self.stage.assert_called_once()
        self.publish.assert_not_called()

    def test_lock_install_failure_never_builds_or_publishes(self):
        self.run.side_effect = subprocess.CalledProcessError(1, ["npm", "ci"])
        with self.assertRaises(subprocess.CalledProcessError):
            entry.build("linux-amd64", self.output)
        self.run.assert_called_once()
        self.stage.assert_not_called()
        self.publish.assert_not_called()

    def test_existing_output_is_untouched_before_side_effects(self):
        self.occupied.return_value = True
        with self.assertRaises(FileExistsError):
            entry.build("linux-amd64", self.output)
        self.run.assert_not_called()
        self.tmp.assert_not_called()
        self.publish.assert_not_called()
