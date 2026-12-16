"""Ordinary one-platform QPKG readback, without installing or executing it."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[4]
commands = runpy.run_path(str(ROOT/"scripts/test-release-downloads.py"))


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


@unittest.skipUnless(os.environ.get("HAPPY_QDK_TEST_DEB"), "use the pinned official QDK 2.5.4")
class ReleasedQnap(unittest.TestCase):
    def test_actual_cli_verifies_only_selected_qpkg_and_original_seal(self):
        fixture = commands["QnapTransport"]()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.inputs(Path(os.environ["HAPPY_QDK_TEST_DEB"]))
        rows = [dict(platform="qnap", architecture=arch, qdkFormat="native-fresh-pair-v1",
                     path=str(path), sha256=sha(path)) for arch, path in fixture.files.items()]
        fixture.receipt.write_text(json.dumps(dict(source=fixture.identity["sourceCommit"],
                                                  tree=fixture.identity["sourceTree"],
                                                  binaries=fixture.products, artifacts=rows)))
        members = {path.name: sha(path) for path in fixture.folder.iterdir()}
        manifest = dict(**fixture.identity, products=fixture.products, files=members, mode="release",
                        nasSigned=False, openwrtSigned=True, qnapFreshOnly=True)
        proof = fixture.root/"proof"
        proof.mkdir(mode=0o700)
        meta, seal = proof/"release.json", proof/"SHA256SUMS.release"

        def seal_manifest(value):
            meta.write_text(json.dumps(value, sort_keys=True), encoding="ascii")
            items = value["files"] | {"release.json": sha(meta)}
            seal.write_text("".join(f"{items[name]}  {name}\n" for name in sorted(items)), encoding="ascii")
            return sha(seal)

        pin = seal_manifest(manifest)
        for arch, original in fixture.files.items():
            with self.subTest(arch=arch):
                selected = fixture.root/arch
                selected.mkdir(mode=0o700)
                copied = selected/original.name
                receipt = selected/"qnap-pair.json"
                shutil.copyfile(original, copied)
                shutil.copyfile(fixture.receipt, receipt)
                self.assertEqual({p.name for p in selected.iterdir()}, {original.name, "qnap-pair.json"})

                def receive(*, ok=False, hint=pin, release_tag=fixture.identity["version"],
                            qts="5.2.10.3577", extra=(), error=1):
                    command = [sys.executable, "-IBS", str(ROOT/"packaging/native/qnap/verify-release-package.py"),
                               "--package-directory", str(selected), "--release-directory", str(proof),
                               "--release-tag", release_tag, "--release-seal-sha256", hint, "--arch", arch,
                               "--target-qts", qts, *extra]
                    result = subprocess.run(command, capture_output=True, timeout=15)
                    self.assertEqual(result.returncode, 0 if ok else error, result.stderr)
                    if ok:
                        report = json.loads(result.stdout)
                        self.assertEqual(report["filename"], original.name)
                        self.assertEqual(report["targetQTS"], qts)
                        self.assertEqual(report["releaseSealSHA256"], pin)
                        self.assertEqual(report["sha256"], members[original.name])
                        self.assertEqual(report["source"], fixture.identity["sourceCommit"])
                        self.assertEqual(report["tree"], fixture.identity["sourceTree"])
                        self.assertTrue(report["freshOnly"])
                        self.assertIs(report["signed"], False)
                    else:
                        self.assertEqual(result.stdout, b"")
                receive(ok=True)
                receive(release_tag="v1.2.4")
                receive(qts="5.0.0")
                receive(qts="5.2")
                receive(hint="0" * 64)
                receive(extra=("--target-qts", "5.2.0"), error=2)
                for asset in (copied, receipt):
                    original_raw = asset.read_bytes()
                    asset.write_bytes(original_raw + b"!")
                    receive()
                    asset.write_bytes(original_raw)
                for drift in (dict(mode="dry-run"), dict(sourceCommit="a" * 40), dict(sourceTree="a" * 40)):
                    bad_pin = seal_manifest(manifest | drift)
                    receive(hint=bad_pin)
                    self.assertEqual(seal_manifest(manifest), pin)


if __name__ == "__main__":
    unittest.main()
