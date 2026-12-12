"""Real native evidence, ELF and receipt; no key, Go invocation or signing tool."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_stage import executable

path = Path(__file__).resolve().parents[1] / "build-native-apks.py"
spec = importlib.util.spec_from_file_location("native_apks", path)
pair = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pair)


class NativeAPKs(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.output = self.root / "release"
        self.source = dict(sourceCommit="a"*40, sourceTree="b"*40, sourceDateEpoch=37)
        self.public = self.root / "fixture.pem"
        self.public.write_bytes(b"not a real key")
        self.options = dict(native_version="fixture", version="1.2.3-r1", revision=self.source["sourceCommit"],
                            amd64_host=self.root/"x86", arm64_host=self.root/"arm",
                            signing_key=self.root/"not-present", public_key=self.public,
                            public_key_sha256=pair.native.digest(self.public), output=self.output)
        self.patch(pair, "ROOT", new=self.root)
        self.identity = self.patch(pair.native, "source_identity", return_value=self.source)
        compiler = "go" + (pair.native.ROOT/".go-version").read_text().strip()
        metadata = {}
        self.records = {}
        for arch, machine in (("amd64", 62), ("arm64", 183)):
            program = self.root / ("bin/packages/happy-fixture-linux-" + arch) / "happy"
            program.parent.mkdir(parents=True)
            program.write_bytes(executable(machine))
            env = pair.native.target_environment("linux", arch)
            settings = {**env, "vcs": "git", "vcs.modified": "false", "vcs.revision": self.source["sourceCommit"]}
            metadata[str(program)] = ("happy: " + compiler + "\n\tpath\thappy.local/happy/cmd/happy\n" +
                                      "".join("\tbuild\t" + k + "=" + v + "\n" for k, v in settings.items()))
            record = dict(format="happy-native-build-verification-v1", kind="product",
                          scope="compile-and-metadata-only", **self.source, command=["go", "build"],
                          environment=env, exit=0, path=str(program), sha256=pair.native.digest(program),
                          size=program.stat().st_size, goVersion=compiler, buildSettings=settings)
            p = pair.native.record_path(self.root, "fixture", arch, "product")
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps(record))
            self.records[arch] = p
        self.patch(pair.native.subprocess, "check_output", side_effect=lambda argv, **kw: metadata[argv[-1]])
        self.builder = self.patch(pair.apk, "build", side_effect=self.package)

    def patch(self, obj, name, **kwargs):
        ctx = patch.object(obj, name, **kwargs)
        self.addCleanup(ctx.stop)
        return ctx.start()

    def package(self, binary, approved, version, host, key, public, dest, target):
        arch = target.removeprefix("linux-")
        self.assertEqual(host, self.options[arch + "_host"])
        self.assertEqual(version, "1.2.3-r1")
        self.assertEqual(approved, pair.native.digest(binary))
        self.assertEqual(public.read_bytes(), b"not a real key")
        self.assertEqual(binary.read_bytes(), executable(62 if arch == "amd64" else 183))
        dest.write_bytes(b"local fixture " + binary.read_bytes())
        return pair.native.digest(dest)

    def test_exact_pair_and_non_overwrite(self):
        receipt = pair.build(**self.options)
        self.assertEqual(receipt, json.loads((self.output/"openwrt-pair.json").read_bytes()))
        self.assertEqual(set(receipt), {"source", "tree", "binaries", "artifacts"})
        self.assertEqual((receipt["source"], receipt["tree"]), ("a"*40, "b"*40))
        self.assertEqual([r["architecture"] for r in receipt["artifacts"]], ["amd64", "arm64"])
        for row in receipt["artifacts"]:
            self.assertEqual(set(row), {"platform", "architecture", "path", "sha256", "key", "key_sha256"})
            self.assertEqual(row["platform"], "openwrt")
            self.assertEqual(row["key"], str(self.public))
            self.assertEqual(row["key_sha256"], pair.native.digest(self.public))
            self.assertEqual(row["sha256"], pair.native.digest(Path(row["path"])))
            arch = row["architecture"]
            self.assertEqual(receipt["binaries"][arch], json.loads(self.records[arch].read_bytes())["sha256"])
        with self.assertRaises(FileExistsError):
            pair.build(**self.options)
        self.assertEqual(self.builder.call_count, 2)

    def test_mixed_source_or_wrong_machine_blocks_both_before_signing(self):
        record = self.records["arm64"]
        spec = json.loads(record.read_bytes())
        record.write_text(json.dumps({**spec, "sourceTree": "c"*40}))
        with self.assertRaises(ValueError):
            pair.build(**self.options)
        path = Path(spec["path"])
        path.write_bytes(executable(62))
        record.write_text(json.dumps({**spec, "sha256": pair.native.digest(path)}))
        with self.assertRaises(ValueError):
            pair.build(**self.options)
        self.builder.assert_not_called()

    def test_public_key_pin_and_scope_are_required_before_signing(self):
        with self.assertRaises(ValueError):
            pair.build(**{**self.options, "public_key_sha256": "c"*64})
        (self.root/"another.pub").write_bytes(b"fixture")
        with self.assertRaises(ValueError):
            pair.build(**self.options)
        self.builder.assert_not_called()

    def test_first_apk_rechecked_after_second_build(self):
        outputs = []
        def changed(*args):
            value = self.package(*args)
            outputs.append(args[-2])
            if len(outputs) == 2:
                outputs[0].write_bytes(b"changed")
            return value
        self.builder.side_effect = changed
        with self.assertRaises(ValueError):
            pair.build(**self.options)
        self.assertEqual(self.builder.call_count, 2)
        self.assertFalse(self.output.exists())

    def test_late_source_change_never_publishes(self):
        self.identity.side_effect = [self.source, {**self.source, "sourceTree": "c"*40}]
        with self.assertRaises(ValueError):
            pair.build(**self.options)
        self.assertFalse(self.output.exists())

    def test_changed_native_record_has_no_receipt(self):
        def late_edit(*args):
            digest = self.package(*args)
            if args[-1] == "linux-arm64":
                self.records["amd64"].write_text("{}")
            return digest
        self.builder.side_effect = late_edit
        with self.assertRaisesRegex(ValueError, "build evidence changed"):
            pair.build(**self.options)
        self.assertFalse(self.output.exists())
