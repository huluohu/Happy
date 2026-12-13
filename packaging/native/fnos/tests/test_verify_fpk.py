"""Receiver readback of controlled native artifacts; no fnpack, install or external tools."""
import contextlib
import io
import json
from pathlib import Path
import runpy
import sys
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
                    self.assertNotIn("nativeArchiveSHA256", report)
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

    def test_received_trio_requires_the_same_explicit_pin_at_join_and_independent_readback(self):
        # Exercise both production CLI parsers and the real held-directory
        # FPK verifier. No device, fnpack, or other platforms' tools.
        scripts = HERE.parents[2] / "scripts"
        join = runpy.run_path(str(scripts / "join-platform-cohort.py"))["main"]
        verify = runpy.run_path(str(scripts / "verify-platform-cohort.py"))["main"]
        fixture = tests["BuildFPK"]()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.release()
        with patch.dict(fixture.build.__globals__, pack=fixture.pack_fixture):
            rec = fixture.build(*fixture.args)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            received = fixture.output.rename(root / "received")
            self.assertFalse(fixture.output.exists())
            sidecar = received / "fnos.json"
            original = {p.name: p.read_bytes() for p in received.iterdir()}
            pin = sha(original["fnos.json"])
            approved = ["--fnos-receipt-sha256", pin]
            output = root / "candidate.json"
            arches = ("amd64", "arm64")
            bins = dict(rec["binaries"], arm64="4" * 64)

            def rows(platform):
                return [dict(platform=platform, architecture=a, path=str(root / (platform + a)),
                             sha256=rec["nativeArchiveSHA256"] if (platform, a) == ("linux", "amd64")
                             else "3" * 64) for a in arches]

            def other(row, *_):
                self.assertNotEqual(row["platform"], "fnos")
                return dict(row, apkVersion="1.2.3-r1", dsmVersion="1.2.3")

            args = ["--version", "v1", "--native-checksums", str(root / "SHA256SUMS.linux"),
                    "--apk-root", str(root), "--fnos", str(sidecar), "--output", str(output)]
            for role in ("docker", "openwrt"):
                path = root / (role + ".json")
                pair = rows(role)
                if role == "openwrt":
                    for row in pair:
                        row.update(key="fixture", key_sha256="5" * 64)
                path.write_text(json.dumps(dict(source=rec["source"], tree=rec["tree"],
                                                binaries=bins, artifacts=pair)))
                args.extend(["--" + role, str(path)])
            namespace = join.__globals__["join"].__globals__
            with patch.dict(namespace, linux_rows=lambda *_: rows("linux"), dsm_rows=lambda *_: rows("dsm"),
                            qnap_rows=lambda *_: rows("qnap")), \
                    patch.dict(namespace["check"]["verify_candidate"].__globals__, artifact=other), \
                    patch.dict(verify.__globals__, artifact=other), \
                    contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()), \
                    patch("subprocess.run") as run:
                for flags in ([], ["--fnos-receipt-sha256", "0" * 64], approved * 2):
                    with self.assertRaises(SystemExit):
                        join(args + flags)
                    self.assertFalse(output.exists())
                join(args + approved)
                candidate = json.loads(output.read_bytes())
                self.assertEqual(candidate["fnosHandoffSHA256"], pin)
                self.assertNotIn("fnosReceiptSHA256", candidate)
                row, = [r for r in candidate["artifacts"] if r["platform"] == "fnos"]
                name = Path(rec["artifacts"][0]["path"]).name
                self.assertEqual(row["path"], str(received / name))

                def readback(ok, flags=approved):
                    argv = ["verify-platform-cohort.py", "--receipt", str(output),
                            "--receipt-sha256", sha(output.read_bytes()), *flags]
                    stream = io.StringIO()
                    with patch.object(sys, "argv", argv), contextlib.redirect_stdout(stream):
                        if ok:
                            verify()
                            report = json.loads(stream.getvalue())
                            self.assertFalse(report["release"])
                            self.assertFalse(report["runtimeVerified"])
                            observed, = [r for r in report["artifacts"] if r["platform"] == "fnos"]
                            self.assertEqual(observed["artifactSHA256"], sha(original[name]))
                        else:
                            with self.assertRaises(SystemExit):
                                verify()
                            self.assertEqual(stream.getvalue(), "")

                readback(True)
                readback(False, [])
                readback(False, ["--fnos-receipt-sha256", "0" * 64])
                readback(False, approved * 2)
                linux, = [r for r in candidate["artifacts"] if r["platform"] == "linux"
                          and r["architecture"] == "amd64"]
                for obj, key, value in ((candidate, "source", "c" * 40), (candidate, "tree", "d" * 40),
                                        (candidate["binaries"], "amd64", "c" * 64),
                                        (linux, "sha256", "c" * 64), (row, "architecture", "arm64"),
                                        (row, "path", str(received / "extra.fpk")), (row, "sha256", "d" * 64)):
                    with patch.dict(obj, {key: value}):
                        output.write_text(json.dumps(candidate))
                        readback(False)
                output.write_text(json.dumps(candidate))
                (received / name).write_bytes(original[name] + b" ")
                readback(False)
                (received / name).write_bytes(original[name])
                readback(True)
                run.assert_not_called()
            self.assertEqual(original, {p.name: p.read_bytes() for p in received.iterdir()})


if __name__ == "__main__":
    unittest.main()
