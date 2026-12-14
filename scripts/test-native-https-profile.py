"""Local source-selection tests; no Go programs or services run."""
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch

native = runpy.run_path(str(Path(__file__).with_name("native-packages.py")))
producer = native["restart_bundle_v2"]
select = native["https_restart_inventory"]


class ProfileSelection(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.assets = self.root / native["ADAPTER"] / "internal/native/assets"
        self.assets.mkdir(parents=True)
        for name in ["happy.service.in", "happy-https.service.in"]:
            original = Path(__file__).resolve().parent.parent / native["ADAPTER"] / "internal/native/assets" / name
            (self.assets / name).write_bytes(original.read_bytes())

        def git(*args):
            return subprocess.check_output(["git", *args], cwd=self.root).decode().strip()

        git("init", "-q")
        git("add", ".")
        git("-c", "user.name=fixture", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false",
            "-c", "core.hooksPath=/dev/null", "commit", "-qm", "synthetic templates")
        self.source = dict(sourceCommit=git("rev-parse", "HEAD"), sourceTree=git("rev-parse", "HEAD^{tree}"))
        base = self.assets / "happy.service.in"
        self.inventory = dict(format="happy-native-inventory-v1", predecessors=[], compatibilityFiles=[],
                              payloadFiles=[dict(path="happy.service.in", mode=0o644, size=base.stat().st_size,
                                                 sourcePath=str(base), sha256=hashlib.sha256(base.read_bytes()).hexdigest())])

    def test_pinned_alternative_is_not_the_default_and_requires_the_commit(self):
        actual = select(self.root, self.source, self.inventory)
        self.assertEqual(actual["format"], "happy-native-restart-https-inventory-v2")
        row, = actual["payloadFiles"]
        self.assertNotEqual(row["sha256"], self.inventory["payloadFiles"][0]["sha256"])
        self.assertEqual(row["path"], "happy.service.in")
        Path(row["sourcePath"]).write_bytes((self.assets / "happy.service.in").read_bytes())
        with self.assertRaises(ValueError):
            select(self.root, self.source, self.inventory)

    def test_distinct_output_and_no_replacement(self):
        evidence = native["evidence_dir"](self.root, "v1")
        evidence.mkdir(parents=True)
        (evidence / "amd64-inventory.json").write_text(json.dumps(self.inventory))
        packages = self.root / "bin/packages"
        packages.mkdir(parents=True, exist_ok=True)
        old = packages / "happy-native-restart-v2-v1-linux-amd64.tar.gz"
        old.write_bytes(b"existing fixture")

        def assemble(path, source, output, *, restart_v2, https):
            self.assertTrue(restart_v2 and https)
            self.assertEqual(json.loads(path.read_bytes()), select(self.root, self.source, self.inventory))
            output.write_bytes(b"isolated fixture only")

        with patch.dict(producer.__globals__, ROOT=self.root, inventory=lambda *args:self.inventory,
                        source_identity=lambda:self.source, build_bundle=assemble), patch("builtins.print"):
            producer(["v1", "amd64"], https=True)
            with self.assertRaises(ValueError):
                producer(["v1", "amd64"], https=True)
        self.assertEqual(old.read_bytes(), b"existing fixture")
        self.assertEqual((packages / "happy-native-restart-https-v2-v1-linux-amd64.tar.gz").read_bytes(),
                         b"isolated fixture only")


if __name__ == "__main__":
    unittest.main()
