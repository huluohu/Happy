"""Receiver readback of controlled native artifacts; no fnpack, install or external tools."""
import contextlib
import io
import json
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parents[1]
tests = runpy.run_path(str(HERE / "tests/test_build_fpk.py"))
sha = tests["fixture"]["sha"]


class Receive(unittest.TestCase):
    def test_verify_original_and_moved_unsigned_handoff(self):
        main = runpy.run_path(str(HERE / "verify-fpk.py"))["main"]
        fixture = tests["BuildFPK"]()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.release()
        with patch.dict(fixture.build.__globals__, pack=fixture.pack_fixture):
            receipt = fixture.build(*fixture.args)
        folder = fixture.output
        name = "Happy-1.2.3-x86-unsigned.fpk"
        original = {x.name: x.read_bytes() for x in folder.iterdir()}
        pin = sha(original["fnos.json"])

        def check(accepted, digest=pin):
            argv = ["--directory", str(folder), "--receipt-sha256", digest]
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()), \
                    patch("subprocess.run") as run, patch("subprocess.Popen") as spawn:
                if accepted:
                    main(argv)
                    report = json.loads(out.getvalue())
                    self.assertFalse(report["signed"])
                    self.assertEqual(report["filename"], name)
                    self.assertEqual(report["sha256"], sha(original[name]))
                    self.assertEqual(report["happySHA256"], receipt["binaries"]["amd64"])
                    self.assertNotIn(str(fixture.output), out.getvalue())
                else:
                    with self.assertRaises(SystemExit) as refusal:
                        main(argv)
                    self.assertEqual(refusal.exception.code, 1)
                    self.assertEqual(out.getvalue(), "")
                run.assert_not_called()
                spawn.assert_not_called()

        check(True)
        with tempfile.TemporaryDirectory() as other:
            folder = folder.rename(Path(other) / "received")
            self.assertFalse(fixture.output.exists())
            check(True)
            check(False, "0" * 64)
            self.assertEqual(original, {x.name: x.read_bytes() for x in folder.iterdir()})
            for key, data in original.items():
                target = folder / key
                target.write_bytes(data + b" ")
                check(False)
                target.write_bytes(data)
            sidecar = folder / "fnos.json"
            row, = receipt["artifacts"]
            for changed in (dict(receipt, signed=True), dict(receipt, tree="0" * 40),
                            dict(receipt, artifacts=[dict(row, architecture="arm64")]),
                            dict(receipt, artifacts=[dict(row, path="/old/other.fpk")]),
                            dict(receipt, artifacts=[dict(row, path="/old/../" + name)])):
                sidecar.write_text(json.dumps(changed))
                check(False, sha(sidecar.read_bytes()))
            sidecar.write_bytes(original["fnos.json"])
            saved = (folder / name).rename(Path(other) / name)
            check(False)
            (folder / name).symlink_to(saved)
            check(False)
            self.assertEqual(saved.read_bytes(), original[name])


if __name__ == "__main__":
    unittest.main()
