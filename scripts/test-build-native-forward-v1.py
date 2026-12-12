"""Only exercise the ABI1 build wiring with synthetic inputs. Never run Go or install."""
from hashlib import sha256
import json
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

entry = runpy.run_path(str(Path(__file__).with_name("build-native-forward-v1.py")))
build = entry["build"]
cli = entry["cli"]


def digest(raw):
    return sha256(raw).hexdigest()


class Forward(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.source = dict(sourceCommit="b"*40, sourceTree="c"*40, sourceDateEpoch=1)
        self.output = self.root / "bin/native-forward"
        self.called = 0
        self.old = dict(format="happy-native-linux-v1", adapterABI=1, releaseId="previous",
                        releaseSequence=3, sourceCommit="a"*40, sourceTree="d"*40, os="linux",
                        arch="amd64", goVersion="go1.27.4", isa="v1", cgoEnabled=False,
                        stateReadSchemas=[*range(1,13),16,17,18,19], stateWriteCeiling=19,
                        cliProfile="happy-060bf561-v1", files=[
                            dict(path=name, sha256=digest(name.encode()), size=9, mode=0o755)
                            for name in ("happy", "happy-native")], upgradeFrom=[])
        self.inventory = dict(format="happy-native-inventory-v1",
                              product=dict(sha256="2"*64), helper=dict(sha256="3"*64),
                              compatibilityFiles=[], predecessors=[])
        for role in ("helper", "product"):
            self.inventory[role].update(sourceCommit="b"*40, sourceTree="c"*40, goVersion="go1.27.4",
                                        os="linux", arch="amd64", isa="v1", cgoEnabled=False,
                                        path=str(self.root / role), verificationSHA256="9"*64)
        self.inventory["sourceDateEpoch"] = 1
        self.inventory["payloadFiles"] = [dict(path=name, sourcePath=str(self.root / name),
                                               sha256=digest(name.encode()), size=len(name), mode=0o644)
                                          for name in ("README.md", "web.cdx.json")]
        self.path = self.root / "manifest.json"
        self.evidence = self.root / "evidence.json"
        self.retained = self.root / "bin/packages/native-evidence/happy-v1/amd64-inventory.json"
        self.retained.parent.mkdir(parents=True)
        self.log = self.root / "traces"
        self.log.mkdir()
        cases = []
        for name in entry["CASES"]:
            blob = ("synthetic: " + name).encode()
            pin = digest(blob)
            (self.log / (pin + ".log")).write_bytes(blob)
            cases.append(dict(name=name, result="pass", traceSHA256=pin))
        self.proof = dict(format="happy-forward-evidence-v1",
                          old=dict(sourceCommit="a"*40, sourceTree="d"*40, binarySHA256=digest(b"happy"),
                                   cliProfile=self.old["cliProfile"]),
                          new=dict(sourceCommit="b"*40, sourceTree="c"*40, binarySHA256="2"*64,
                                   cliProfile=self.old["cliProfile"]),
                          os="linux", arch="amd64", fixtureSuite="native-forward-v1",
                          fixtureSourceTree="c"*40, executionKind="actual-binaries",
                          execution=dict(runner="fixture", os="linux", kernel="fixture", arch="amd64"),
                          cases=cases, verdict="pass")
        self.args = ["v1","amd64","--source","b"*40,"--sequence","4",
                     "--manifest",str(self.path),"--evidence",str(self.evidence),
                     "--traces",str(self.log)]
        self.seal()
        for mock in (patch.object(build, "ROOT", self.root),
                     patch.object(build, "source_identity", return_value=self.source),
                     patch.object(build, "inventory", return_value=self.inventory),
                     patch.object(build, "metadata_output", self.metadata),
                     patch.object(build.subprocess, "run", self.command)):
            mock.start()
            self.addCleanup(mock.stop)

    def seal(self):
        self.opts = list(self.args)
        for flag, path, value in (("manifest", self.path, self.old), ("evidence", self.evidence, self.proof),
                                  ("inventory", self.retained, self.inventory)):
            raw = json.dumps(value, separators=(",", ":")).encode()
            path.write_bytes(raw)
            self.opts.extend(["--" + flag + "-sha256", digest(raw)])

    def metadata(self, cmd, **kwargs):
        self.assertIn("--no-replace-objects", cmd)
        if "merge-base" in cmd:
            self.assertEqual(cmd[-3:], ["--is-ancestor", "a"*40, "b"*40])
            return ""
        self.assertEqual(cmd[-1], "a"*40 + "^{tree}")
        return "d"*40 + "\n"

    def command(self, cmd, **kw):
        self.assertEqual(cmd[:5], ["sh", "scripts/go.sh", "run",
                                    "./packaging/native/linux-systemd/cmd/happy-native", "bundle"])
        opts = dict(zip(cmd[5::2], cmd[6::2]))
        self.assertEqual(opts["--release-sequence"], "4")
        inputs = json.loads(Path(opts["--inventory"]).read_bytes())
        self.assertEqual(inputs["predecessors"], [self.old])
        self.assertEqual(len(inputs["compatibilityFiles"]), 9)
        for record in inputs["compatibilityFiles"]:
            data = Path(record["sourcePath"]).read_bytes()
            self.assertEqual(record["sha256"], digest(data))
            self.assertEqual(record["size"], len(data))
            self.assertEqual(record["mode"], 0o644)
            if record["path"].endswith(".json"):
                self.assertEqual(data, self.evidence.read_bytes())
                self.assertEqual(record["path"], "compatibility/" + digest(b"happy") + "/" + "2"*64 + ".json")
        self.called += 1
        Path(opts["--out"]).write_bytes(b"test fixture")
        receipt = dict(operation="bundle", status="built", code="", archiveSHA256=digest(b"test fixture"),
                       manifestSHA256="f"*64)
        return build.subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(receipt).encode())

    def reject(self):
        with self.assertRaises((ValueError, OSError)):
            cli(self.opts)
        self.assertEqual(self.called, 0)

    def test_forwards_only_reviewed_bytes(self):
        result = cli(self.opts)
        self.assertEqual(self.called, 1)
        self.assertEqual(result["archiveSHA256"], digest(b"test fixture"))
        self.assertFalse(result["runtimeVerified"])
        self.assertNotIn(str(self.root), json.dumps(result))
        self.assertEqual(len(list(self.output.glob("*.tar.gz"))), 1)
        self.assertFalse(list((self.root / "bin/packages").glob("*.tar.gz")))
        self.called = 0
        self.reject()

    def test_verify_requires_existing_candidate_before_go(self):
        with patch.object(build, "inventory", side_effect=AssertionError("premature metadata")):
            with self.assertRaises(OSError):
                cli(self.opts + ["--verify-archive-sha256", "1"*64])
        self.assertFalse(self.output.exists())
        self.assertEqual(self.called, 0)

    def test_reproduce_no_republication_or_implicit_approval(self):
        result = cli(self.opts)
        archive = self.output / result["archive"]
        before = archive.stat()
        args = self.opts + ["--verify-archive-sha256", result["archiveSHA256"]]
        with patch.object(build, "publish_native_bundle", side_effect=AssertionError("republished")):
            checked = cli(args)
        self.assertEqual(checked, dict(result, status="abi1-forward-reproduced"))
        self.assertFalse(checked["runtimeVerified"] or checked["upgradeAuthorized"])
        self.assertEqual(self.called, 2)
        self.assertEqual(list(self.output.iterdir()), [archive])
        self.assertEqual(before.st_ino, archive.stat().st_ino)
        self.assertEqual(before.st_ctime_ns, archive.stat().st_ctime_ns)
        self.assertEqual(archive.read_bytes(), b"test fixture")

    def test_verify_checks_pins_and_identity_before_rebuild(self):
        result = cli(self.opts)
        archive = self.output / result["archive"]
        args = self.opts + ["--verify-archive-sha256", result["archiveSHA256"]]
        with patch.object(build, "inventory", side_effect=AssertionError("premature metadata")):
            for pin in ("", "not-a-pin", "0"*64):
                with self.assertRaises(ValueError):
                    cli(args[:-1] + [pin])
            with self.assertRaises(SystemExit):
                cli(args + args[-2:])
            trace = next(self.log.iterdir())
            original = trace.read_bytes()
            trace.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                cli(args)
            trace.write_bytes(original)
            copy = self.root / "elsewhere"
            archive.rename(copy)
            archive.symlink_to(copy)
            with self.assertRaises(ValueError):
                cli(args)
            self.assertTrue(archive.is_symlink())
            self.assertEqual(copy.read_bytes(), b"test fixture")
        self.assertEqual(self.called, 1)

    def test_verify_rejects_different_rebuild_or_replaced_target(self):
        result = cli(self.opts)
        archive = self.output / result["archive"]
        args = self.opts + ["--verify-archive-sha256", result["archiveSHA256"]]
        for failure in ("different", "replaced", "failed"):
            def command(cmd, **kw):
                proc = self.command(cmd, **kw)
                if failure == "different":
                    Path(cmd[-1]).write_bytes(b"different verified output")
                    receipt = json.loads(proc.stdout)
                    receipt["archiveSHA256"] = digest(b"different verified output")
                    proc.stdout = json.dumps(receipt).encode()
                elif failure == "replaced":
                    copy = self.root / "other"
                    copy.write_bytes(archive.read_bytes())
                    copy.replace(archive)
                else:
                    raise build.subprocess.CalledProcessError(2, "bundle")
                return proc
            with self.subTest(failure=failure), patch.object(build.subprocess, "run", command):
                with self.assertRaises((ValueError, build.subprocess.CalledProcessError)):
                    cli(args)
                self.assertEqual(list(self.output.iterdir()), [archive])
                self.assertEqual(archive.read_bytes(), b"test fixture")

    def test_release_binds_reviewed_payload_not_build_location(self):
        previous = cli(self.opts)
        changed = self.inventory["payloadFiles"][0]
        changed.update(sha256=digest(b"new guide"), size=9)
        self.seal()
        revised = cli(self.opts)
        self.assertNotEqual(previous["releaseId"], revised["releaseId"])
        for role in ("product", "helper"):
            self.inventory[role].update(path="/relocated/" + role, verificationSHA256="7"*64)
        for item in self.inventory["payloadFiles"]:
            item["sourcePath"] = "/relocated/" + item["path"]
        self.inventory["payloadFiles"].reverse()
        self.seal()
        (self.output / revised["archive"]).unlink()
        self.assertEqual(cli(self.opts)["releaseId"], revised["releaseId"])

    def test_replaced_input(self):
        for path in (self.path, self.evidence, self.retained, next(self.log.iterdir())):
            original = path.read_bytes()
            path.write_bytes(original + b" ")
            self.reject()
            path.write_bytes(original)

    def test_non_forward(self):
        for seq in ("3", "2", "0"):
            self.opts[5] = seq
            self.reject()

    def test_mixed_abi_or_identity(self):
        for key,value in (("adapterABI",2), ("stateWriteCeiling",36), ("arch","arm64"), ("sourceCommit","b"*40)):
            old = self.old[key]
            self.old[key] = value
            self.seal()
            self.reject()
            self.old[key] = old

    def test_fake_or_incomplete(self):
        for item, key, value in ((self.proof,"executionKind","dry-run"), (self.proof["new"],"binarySHA256","f"*64),
                                 (self.proof["old"],"sourceTree","e"*40), (self.proof["execution"],"arch","arm64"),
                                 (self.proof["cases"][0],"result","skipped"),
                                 (self.proof["cases"][0],"name",self.proof["cases"][1]["name"])):
            old = item[key]
            item[key] = value
            self.seal()
            self.reject()
            item[key] = old
        self.proof["cases"].pop()
        self.seal()
        self.reject()

    def test_missing_ancestry(self):
        with patch.object(build, "metadata_output", side_effect=build.subprocess.CalledProcessError(1, "git")):
            with self.assertRaises(build.subprocess.CalledProcessError):
                cli(self.opts)
        self.assertEqual(self.called, 0)

    def test_no_publish_if_bundle_refuses_or_hash_differs(self):
        def mismatched(cmd, **kw):
            result = self.command(cmd, **kw)
            Path(cmd[-1]).write_bytes(b"changed after verifier")
            return result
        with patch.object(build.subprocess, "run", mismatched):
            with self.assertRaises(ValueError):
                cli(self.opts)
        with patch.object(build.subprocess, "run", side_effect=build.subprocess.CalledProcessError(2, "bundle")):
            with self.assertRaises(build.subprocess.CalledProcessError):
                cli(self.opts)
        self.assertFalse(list(self.output.iterdir()))

    def test_symlink_trace(self):
        trace = next(self.log.iterdir())
        trace.rename(self.root / "outside")
        trace.symlink_to(self.root / "outside")
        self.reject()


if __name__ == "__main__":
    unittest.main()
