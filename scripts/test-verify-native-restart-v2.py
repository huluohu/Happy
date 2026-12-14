"""Controlled readback fixtures only. No Go, systemd, installer or product invocation."""
from hashlib import sha256
import io
import json
from pathlib import Path
import runpy
import tarfile
import tempfile
import unittest
from unittest.mock import patch

v = runpy.run_path(str(Path(__file__).with_name("verify-native-restart-v2.py")))
build = v["build"]
verify = v["verify"]
producer = build.build_bundle
source = dict(sourceCommit="a"*40, sourceTree="b"*40, sourceDateEpoch=12)


def bundle(arch, *, template=None, **changes):
    files = {"happy":b"owned product", "happy-native":b"owned helper"}
    doc = dict(format="happy-native-linux-v2", adapterABI=2, cliProfile="happy-native-restart-v2",
               sourceCommit=source["sourceCommit"], sourceTree=source["sourceTree"],
               releaseId="candidate-v2-"+source["sourceCommit"], releaseSequence=1,
               stateReadSchemas=[*range(1,13), *range(16,29), *range(31,37)], stateWriteCeiling=36,
               os="linux", arch=arch, upgradeFrom=[])
    if template is not None:
        files["happy.service.in"] = template
    doc.update(changes)
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as tar:
        for name, raw in {**files, "manifest.json":json.dumps(doc).encode()}.items():
            entry = tarfile.TarInfo(name)
            entry.mode = 0o644 if name in ("manifest.json", "happy.service.in") else 0o755
            entry.size = len(raw)
            tar.addfile(entry, io.BytesIO(raw))
    return data.getvalue()


class RestartCheck(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.evidence = build.evidence_dir(self.root, "v1")
        self.evidence.mkdir(parents=True)
        self.inv = dict(format="happy-native-inventory-v1", predecessors=[], compatibilityFiles=[],
                        product={"sha256":sha256(b"owned product").hexdigest()},
                        helper={"sha256":sha256(b"owned helper").hexdigest()})
        for arch in ("amd64", "arm64"):
            (self.evidence/(arch+"-inventory.json")).write_bytes(build.json_bytes(self.inv))
        self.calls = 0

        def rebuild(path, before, output, *, restart_v2):
            self.calls += 1
            self.assertIs(restart_v2, True)
            self.assertEqual(before, source)
            self.assertEqual(json.loads(path.read_bytes()), dict(self.inv,format="happy-native-restart-inventory-v2"))
            output.write_bytes(self.rebuilt)

        overrides = patch.multiple(build, ROOT=self.root, source_identity=lambda:source,
                                   inventory=lambda *args:self.inv.copy(), build_bundle=rebuild)
        overrides.start()
        self.addCleanup(overrides.stop)

    def check(self, arch="amd64", *, pin=None, rebuilt=None, **changes):
        path = self.root/f"bin/packages/happy-native-restart-v2-v1-linux-{arch}.tar.gz"
        raw = bundle(arch, **changes)
        self.rebuilt = rebuilt or raw
        path.write_bytes(raw)
        return verify("v1", arch, pin or sha256(raw).hexdigest())

    def test_https_profile_requires_its_own_unit_id_and_selection(self):
        template = b"fixture HTTPS unit"
        selected = dict(self.inv, format="happy-native-restart-https-inventory-v2",
                        payloadFiles=[dict(path="happy.service.in", size=len(template),
                                           sha256=sha256(template).hexdigest())])
        def rebuild(path, before, output, *, restart_v2, https):
            self.assertTrue(https and restart_v2)
            self.assertEqual(json.loads(path.read_bytes()), selected)
            output.write_bytes(self.rebuilt)

        with patch.object(build, "https_restart_inventory", return_value=selected), patch.object(build, "build_bundle", rebuild):
            for arch in ("amd64", "arm64"):
                path = self.root/f"bin/packages/happy-native-restart-https-v2-v1-linux-{arch}.tar.gz"
                correct = dict(format="happy-native-linux-https-v2", cliProfile="happy-native-restart-https-v2",
                               releaseId="candidate-https-v2-"+source["sourceCommit"], template=template)
                for delta in ({}, {"template": b"fixture HTTP unit"}, {"format": "happy-native-linux-v2"},
                              {"cliProfile":"happy-native-restart-v2"}, {"releaseId":"candidate-v2-"+source["sourceCommit"]}):
                    self.rebuilt = bundle(arch, **(correct | delta))
                    path.write_bytes(self.rebuilt)
                    pin = sha256(self.rebuilt).hexdigest()
                    if delta:
                        with self.assertRaises(ValueError):
                            verify("v1", arch, pin, https=True)
                    else:
                        result = verify("v1", arch, pin, https=True)
                        self.assertEqual(result["status"], "fresh-only-restart-https-v2-rebuilt")
                        self.assertFalse(result["runtimeVerified"] or result["upgradeAuthorized"] or result["release"])

    def test_separate_build_checks_both_executables_without_changing_default(self):
        for arch in ("amd64", "arm64"):
            path = self.evidence/(arch+"-inventory.json")
            before = path.read_bytes()
            proof = self.check(arch)
            self.assertEqual(proof["helperSHA256"], self.inv["helper"]["sha256"])
            self.assertEqual(proof["happySHA256"], self.inv["product"]["sha256"])
            self.assertFalse(proof["runtimeVerified"])
            self.assertEqual(path.read_bytes(), before)

    def test_integration_uses_only_explicit_v2_bundler_and_rechecks_the_pin(self):
        def invoke(command, **kwargs):
            self.assertEqual(command[3:5], ["./packaging/native/linux-systemd/cmd/happy-native", "bundle"])
            self.assertEqual(command[7:12], ["--release-id", "candidate-v2-"+source["sourceCommit"],
                                             "--release-sequence", "1", "--out"])
            self.assertEqual(json.loads(Path(command[6]).read_bytes())["format"],
                             "happy-native-restart-inventory-v2")
            Path(command[12]).write_bytes(self.rebuilt)
            (self.root/"bin/packages/happy-native-restart-v2-v1-linux-amd64.tar.gz").write_bytes(b"changed")

        with patch.object(build, "build_bundle", producer), patch.object(build.subprocess, "run", side_effect=invoke) as run:
            with self.assertRaisesRegex(ValueError, "changed during verification"):
                self.check()
            run.assert_called_once()

    def test_no_compatibility_or_predecessor_inputs(self):
        for key in ("compatibilityFiles", "predecessors"):
            self.inv[key] = [{}]
            (self.evidence/"amd64-inventory.json").write_bytes(build.json_bytes(self.inv))
            with self.assertRaises(ValueError):
                self.check()
            self.inv[key] = []
        self.assertEqual(self.calls, 0)

    def test_wrong_pin_or_stale_inventory_refused_before_rebuilding(self):
        with self.assertRaises(ValueError):
            self.check(pin="f"*64)
        (self.evidence/"amd64-inventory.json").write_bytes(b"{}")
        with self.assertRaises(ValueError):
            self.check()
        self.assertEqual(self.calls, 0)

    def test_rebuilt_bytes_role_or_scope_mismatch_refused(self):
        for change in (dict(rebuilt=b"different"), dict(adapterABI=1), dict(format="happy-native-linux-v1"),
                       dict(cliProfile="happy-060bf561-v1"), dict(releaseId="candidate-"+source["sourceCommit"]),
                       dict(releaseSequence=2), dict(upgradeFrom=[{}]), dict(stateWriteCeiling=19),
                       dict(stateReadSchemas=list(range(1,37))), dict(sourceTree="c"*40),
                       dict(releaseSequence=True)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.check(**change)
        self.inv["helper"]["sha256"] = "f"*64
        (self.evidence/"amd64-inventory.json").write_bytes(build.json_bytes(self.inv))
        with self.assertRaises(ValueError):
            self.check()


if __name__ == "__main__":
    unittest.main()
