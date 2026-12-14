"""Only exercise the ABI1 build wiring with synthetic inputs. Never run Go or install."""
from hashlib import sha256
import json
import gzip
import io
import tarfile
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
        self.template = (Path(__file__).resolve().parents[1] / build.ADAPTER /
                         "internal/native/assets/happy.service.in").read_bytes()
        self.old["files"].append(dict(path="happy.service.in", size=len(self.template),
                                      mode=0o644, sha256=digest(self.template)))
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
        if cmd[-1] == self.source["sourceCommit"] + "^{tree}":
            return (self.source["sourceTree"] + "\n").encode()
        if cmd[-1] == self.source["sourceCommit"] + ":" + build.ADAPTER + "/internal/native/assets/happy.service.in":
            self.assertEqual(kwargs["env"]["GIT_NO_LAZY_FETCH"], "1")
            if cmd[-3:-1] == ["cat-file", "-s"]:
                return str(len(self.template)).encode()
            self.assertEqual(cmd[-2], "show")
            return self.template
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
                self.assertEqual(record["path"], "compatibility/" + self.proof["old"]["binarySHA256"] + "/" + "2"*64 + ".json")
        self.called += 1
        Path(opts["--out"]).write_bytes(b"test fixture")
        receipt = dict(operation="bundle", status="built", code="", archiveSHA256=digest(b"test fixture"),
                       manifestSHA256="f"*64)
        return build.subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(receipt).encode())

    def reject(self):
        with self.assertRaises((ValueError, OSError)):
            cli(self.opts)
        self.assertEqual(self.called, 0)

    def handoff_fixture(self, arch, fault=None):
        # Simulate the Go bundler only. The CLI, reviewed input checks and
        # helper receiver below consume real private USTAR / gzip bytes.
        self.args[1] = self.old["arch"] = self.proof["arch"] = self.proof["execution"]["arch"] = arch
        self.retained = self.retained.with_name(arch + "-inventory.json")
        machine = 62 if arch == "amd64" else 183
        elf = b"\x7fELF\x02\x01\x01" + bytes(11) + machine.to_bytes(2, "little") + bytes(44)
        payload = {"happy": elf + b"program", "happy-native": elf + b"helper"}
        for kind, name in (("product", "happy"), ("helper", "happy-native")):
            self.inventory[kind].update(arch=arch, sha256=digest(payload[name]),
                                        isa="v1" if arch == "amd64" else "v8.0")
        self.proof["new"]["binarySHA256"] = digest(payload["happy"])
        self.seal()
        if fault == "helper":
            payload["happy-native"] += b"other"

        def bundled(cmd, **kwargs):
            opts = dict(zip(cmd[5::2], cmd[6::2]))
            files = dict(payload)
            for item in json.loads(Path(opts["--inventory"]).read_bytes())["compatibilityFiles"]:
                files[item["path"]] = Path(item["sourcePath"]).read_bytes()
            relation = dict(releaseId=self.old["releaseId"], binarySHA256=digest(b"happy"),
                            compatibilityEvidenceSHA256=digest(self.evidence.read_bytes()))
            if fault == "old":
                relation["releaseId"] = "another"
            if fault == "proof":
                relation["compatibilityEvidenceSHA256"] = "e"*64
            manifest = dict(self.old, releaseId=opts["--release-id"], releaseSequence=4,
                            sourceCommit=self.source["sourceCommit"], sourceTree=self.source["sourceTree"],
                            upgradeFrom=[relation], files=[])
            if fault == "sequence":
                manifest["releaseSequence"] = 1
            if fault == "source":
                manifest["sourceTree"] = "7"*40
            if fault == "arch":
                manifest["arch"] = "arm64"
            for name, raw in sorted(files.items()):
                manifest["files"].append(dict(path=name, sha256=digest(raw), size=len(raw),
                                              mode=0o755 if name in payload else 0o644))
            files["manifest.json"] = build.json_bytes(manifest)
            target = io.BytesIO()
            with tarfile.open(fileobj=target, mode="w", format=tarfile.USTAR_FORMAT) as out:
                for name, raw in sorted(files.items()):
                    item = tarfile.TarInfo(name)
                    item.size, item.mode = len(raw), 0o755 if name in payload else 0o644
                    out.addfile(item, io.BytesIO(raw))
            body = gzip.compress(target.getvalue(), mtime=0)
            Path(opts["--out"]).write_bytes(body)
            record = dict(operation="bundle", status="built", code="", archiveSHA256=digest(body),
                          manifestSHA256=digest(files["manifest.json"]))
            return build.subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(record).encode())

        with patch.object(build.subprocess, "run", bundled):
            prior = cli(self.opts)
            self.assertNotIn("handoff", prior)
            if arch == "arm64":
                self.export()
            args = self.opts + ["--verify-archive-sha256", prior["archiveSHA256"], "--native-handoff"]
            if fault == "replaced":
                handoff = entry["forward_handoff"]

                def replace(*values):
                    result = handoff(*values)
                    original = self.output / prior["archive"]
                    other = self.root / "swapped"
                    other.write_bytes(original.read_bytes())
                    other.replace(original)
                    return result

                with patch.dict(cli.__globals__, forward_handoff=replace):
                    cli(args)
                self.fail("replaced archive accepted")
            checked = cli(args)
        self.assertFalse(checked["upgradeAuthorized"] or checked["runtimeVerified"])
        self.assertEqual(checked["handoff"], dict(format="happy-native-review-v1", approved=False,
            sourceCommit=self.source["sourceCommit"], sourceTree=self.source["sourceTree"],
            artifacts=[dict(arch=arch, bundle=prior["archive"], bundleSHA256=prior["archiveSHA256"],
                            helperSHA256=self.inventory["helper"]["sha256"])]))
        self.assertEqual(checked["upgradeFrom"]["releaseId"], "previous")
        self.assertEqual(checked["upgradeFrom"]["releaseSequence"], 3)
        self.assertNotIn(str(self.root), json.dumps(checked))

    def previous_fixture(self, arch="amd64", fault=None):
        self.args[1] = self.old["arch"] = self.proof["arch"] = self.proof["execution"]["arch"] = arch
        self.old["isa"] = "v1" if arch == "amd64" else "v8.0"
        self.retained = self.retained.with_name(arch + "-inventory.json")
        for role in ("product", "helper"):
            self.inventory[role].update(arch=arch, isa=self.old["isa"])
        machine = 62 if arch == "amd64" else 183
        elf = b"\x7fELF\x02\x01\x01" + bytes(11) + machine.to_bytes(2, "little") + bytes(44)
        files = {"happy":elf+b"old program", "happy-native":elf+b"old helper", "happy.service.in":self.template}
        for name in ("README.md", "THIRD_PARTY_NOTICES.md", "docs/rollback.md", "docs/local-identity.md",
                     "docs/password-policy.md", "core.cdx.json", "web.cdx.json"):
            files[name] = b"fixture"
        self.proof["old"]["binarySHA256"] = digest(files["happy"])
        self.old["files"] = [dict(path=k, sha256=digest(v), size=len(v),
                                  mode=0o755 if k in ("happy", "happy-native") else 0o644)
                             for k, v in sorted(files.items())]
        if fault == "mixed":
            self.proof["old"]["binarySHA256"] = "9"*64
        self.seal()
        files["manifest.json"] = self.path.read_bytes()
        helper = digest(files["happy-native"])
        if fault == "extra":
            files["not-reviewed"] = b"extra"
        if fault in ("happy", "happy-native", "happy.service.in"):
            files[fault] += b"other"
        previous = self.root / ("previous-" + arch + ".tar.gz")
        with tarfile.open(previous, "w:gz", format=tarfile.USTAR_FORMAT) as tar:
            for name, raw in sorted(files.items()):
                item = tarfile.TarInfo(name)
                item.size, item.mode = len(raw), 0o755 if name in ("happy", "happy-native") else 0o644
                tar.addfile(item, io.BytesIO(raw))
        opts = list(self.opts)
        i = opts.index("--manifest")
        opts[i:i+2] = ["--previous-bundle", str(previous), "--previous-bundle-sha256",
                       digest(previous.read_bytes()), "--previous-helper-sha256", helper]
        return previous, opts

    def test_previous_bundle_same_release_no_extracted_manifest(self):
        for arch in ("amd64", "arm64"):
            with self.subTest(arch=arch):
                previous, opts = self.previous_fixture(arch)
                before = previous.stat()
                direct = cli(self.opts)
                self.path.unlink()
                checked = cli(opts + ["--verify-archive-sha256", direct["archiveSHA256"]])
                self.assertEqual(checked, dict(direct, status="abi1-forward-reproduced"))
                self.assertFalse(checked["upgradeAuthorized"] or checked["runtimeVerified"])
                self.assertEqual(previous.stat().st_ctime_ns, before.st_ctime_ns)
                self.assertFalse(self.path.exists())
                (self.output / direct["archive"]).unlink()
                self.assertEqual(cli(opts), direct)

    def test_previous_bundle_pins_and_exclusion(self):
        previous, opts = self.previous_fixture()
        for flag in ("--manifest-sha256", "--previous-bundle-sha256", "--previous-helper-sha256"):
            i = opts.index(flag)
            wrong = list(opts)
            wrong[i+1] = "8"*64
            with self.assertRaises(ValueError):
                cli(wrong)
            with patch("sys.stderr", io.StringIO()):
                for invalid in (opts[:i]+opts[i+2:], opts+opts[i:i+2]):
                    with self.assertRaises(SystemExit):
                        cli(invalid)
        with patch("sys.stderr", io.StringIO()):
            for invalid in (opts+["--manifest",str(self.path)], opts+["--backup-metadata",str(self.root)],
                            opts+["--receipt-sha256","a"*64], self.opts+["--previous-helper-sha256","b"*64]):
                with self.assertRaises(SystemExit):
                    cli(invalid)
        previous.write_bytes(previous.read_bytes()+b"changed")
        with self.assertRaises(ValueError):
            cli(opts)
        self.assertEqual(self.called, 0)

    def test_previous_bundle_wrong_contents_and_sequence(self):
        for fault in ("extra", "happy", "happy-native", "happy.service.in", "mixed", "sequence", "architecture"):
            with self.subTest(fault=fault):
                _, opts = self.previous_fixture(fault=fault)
                if fault == "sequence":
                    opts[opts.index("--sequence")+1] = "5"
                if fault == "architecture":
                    opts[1] = "arm64"
                with self.assertRaises(ValueError):
                    cli(opts)
        self.assertEqual(self.called, 0)

    def test_previous_bundle_replaced_during_assembly(self):
        previous, opts = self.previous_fixture()
        def swap(cmd, **kwargs):
            result = self.command(cmd, **kwargs)
            other = self.root / "copy"
            other.write_bytes(previous.read_bytes())
            other.replace(previous)
            return result
        with patch.object(build.subprocess, "run", swap), self.assertRaises(ValueError):
            cli(opts)
        self.assertEqual(self.called, 1)
        self.assertFalse(list(self.output.glob("*.tar.gz")))

    def test_forward_handoff_both_architectures(self):
        for arch in ("amd64", "arm64"):
            with self.subTest(arch=arch):
                self.handoff_fixture(arch)

    def test_forward_handoff_rejects_mismatched_rebuild(self):
        for fault in ("helper", "old", "proof", "sequence", "source", "arch", "replaced"):
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                self.handoff_fixture("amd64", fault)
            next(self.output.glob("*.tar.gz")).rename(self.root / fault)

    def test_forward_handoff_never_builds_without_an_archive_pin(self):
        with patch("sys.stderr", io.StringIO()):
            for flags in (["--native-handoff"], ["--native-handoff"]*2 + ["--verify-archive-sha256", "1"*64]):
                with self.assertRaises(SystemExit):
                    cli(self.opts + flags)
        self.assertFalse(self.output.exists())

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

    def export(self, *, scope="application-only-v1", changed=None, old=None, unit_change=None):
        identity = "d" * 32
        folder = self.root / identity
        folder.mkdir(mode=0o700)
        own = dict(format="happy-ownership-v1", installID="a"*32,
                   owner=dict(name="sample", UID=400, GID=401),
                   paths=dict(releases="/opt/happy/releases", activation="/opt/happy/activation.json",
                              data="/var/lib/happy", control="/var/lib/happy-native",
                              unit="/etc/systemd/system/happy.service"), resources=[])
        manifest = self.path.read_bytes()
        if old:
            manifest = build.json_bytes(old)
        release = dict(releaseID="previous", directory="/opt/happy/releases/previous-" + digest(b"happy")[:16],
                       binarySHA256=digest(b"happy"), helperSHA256=digest(b"happy-native"),
                       manifestSHA256=digest(manifest))
        unit = self.template.replace(b"{{UID}}", b"400").replace(b"{{GID}}", b"401").replace(
            b"{{RELEASE}}", release["directory"].encode("ascii"))
        if unit_change:
            altered = unit.replace(*unit_change)
            self.assertNotEqual(altered, unit)
            unit = altered
        install = dict(format="happy-installation-v1", installID=own["installID"], owner=own["owner"],
                       release=release, unitSHA256=digest(unit), retainedData=False)
        if changed:
            changed(own, install)
        data = {"receipt.json": build.json_bytes(install), "happy.service": unit,
                "manifest.json": manifest, "ownership.json": build.json_bytes(own)}
        receipt = dict(scope=scope, content=dict(ID=identity, inventorySHA256="b"*64, bytes=12345,
                       entryCount=20, metadataSHA256=digest(b"".join(data.values()))))
        data["verified.json"] = build.json_bytes(receipt)
        for name, raw in data.items():
            (folder / name).write_bytes(raw)
            (folder / name).chmod(0o600)
        i = self.opts.index("--manifest")
        self.opts[i:i+2] = ["--backup-metadata", str(folder), "--receipt-sha256", digest(data["verified.json"])]
        self.opts[self.opts.index("--manifest-sha256")+1] = digest(manifest)
        return folder

    def test_offline_predecessor_same_as_direct_and_reproducible(self):
        direct = cli(self.opts)
        self.export()
        checked = cli(self.opts + ["--verify-archive-sha256", direct["archiveSHA256"]])
        self.assertEqual(checked["releaseId"], direct["releaseId"])
        self.assertEqual(checked["status"], "abi1-forward-reproduced")
        self.assertNotIn("sample", json.dumps(checked))
        self.assertEqual(self.called, 2)

    def test_offline_unit_self_consistent_wrong_uid(self):
        self.export(unit_change=(b"User=400", b"User=402"))
        self.reject()

    def test_offline_unit_self_consistent_wrong_gid(self):
        self.export(unit_change=(b"Group=401", b"Group=403"))
        self.reject()

    def test_offline_unit_self_consistent_other_release(self):
        self.export(unit_change=(b"/opt/happy/releases/previous-", b"/opt/happy/releases/another-"))
        self.reject()

    def test_offline_unit_self_consistent_media_as_app_data(self):
        self.export(unit_change=(b"-data /var/lib/happy ", b"-data /mnt/files "))
        self.reject()

    def test_offline_unit_wrong_predecessor_template(self):
        self.old["files"][-1]["sha256"] = digest(b"other template")
        self.seal()
        self.export()
        self.reject()

    def test_offline_ownership_data_is_not_the_media_root(self):
        self.export(changed=lambda own, inst: own["paths"].update(data="/mnt/files"))
        self.reject()
        self.assertFalse(self.output.exists())

    def test_offline_ownership_requires_exact_unit_target(self):
        self.export(changed=lambda own, inst: own["paths"].update(unit="/etc/systemd/system/other.service"))
        self.reject()
        self.assertFalse(self.output.exists())

    def test_offline_ownership_missing_paths(self):
        self.export(changed=lambda own, inst: own.pop("paths"))
        self.reject()
        self.assertFalse(self.output.exists())

    def test_offline_ownership_extra_role(self):
        self.export(changed=lambda own, inst: own["paths"].update(media="/mnt/files"))
        self.reject()
        self.assertFalse(self.output.exists())

    def test_offline_predecessor_rejects_wrong_owner(self):
        self.export(changed=lambda own, inst: own.update(installID="f"*32))
        self.reject()

    def test_offline_predecessor_rejects_wrong_helper(self):
        self.export(changed=lambda own, inst: inst["release"].update(helperSHA256="f"*64))
        self.reject()

    def test_offline_predecessor_rejects_other_scope(self):
        self.export(scope="upgrade")
        self.reject()

    def test_offline_predecessor_rejects_other_source(self):
        self.export(old=dict(self.old, sourceTree="e"*40))
        self.reject()

    def test_offline_predecessor_binds_id_pins_and_closed_private_set(self):
        folder = self.export()
        options = self.opts[:]
        for flag in ("--manifest-sha256", "--receipt-sha256"):
            self.opts = options[:]
            self.opts[self.opts.index(flag)+1] = "1"*64
            self.reject()
        self.opts = options[:]
        other = folder.rename(self.root / ("f"*32))
        self.opts[self.opts.index("--backup-metadata")+1] = str(other)
        self.reject()
        other.rename(folder)
        self.opts = options
        stray = folder / "data"
        stray.mkdir()
        self.reject()
        stray.rmdir()
        member = folder / "ownership.json"
        member.chmod(0o644)
        self.reject()
        member.chmod(0o600)
        external = member.rename(self.root / "other-owner")
        member.symlink_to(external)
        self.reject()
        member.unlink()
        member.write_bytes(external.read_bytes().replace(b"sample", b"second"))
        member.chmod(0o600)
        self.reject()

    def test_offline_predecessor_requires_explicit_scope(self):
        with self.assertRaises(SystemExit):
            cli(self.opts + ["--receipt-sha256", "a"*64])
        self.export()
        i = self.opts.index("--receipt-sha256")
        for opts in (self.opts[:i] + self.opts[i+2:], self.opts + ["--manifest", str(self.path)],
                     self.opts + self.opts[i:i+2]):
            with self.assertRaises(SystemExit):
                cli(opts)
        self.assertEqual(self.called, 0)

    def test_symlink_trace(self):
        trace = next(self.log.iterdir())
        trace.rename(self.root / "outside")
        trace.symlink_to(self.root / "outside")
        self.reject()


if __name__ == "__main__":
    unittest.main()
