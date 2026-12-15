"""Owned tar and metadata fixtures. No Go, target binaries, service or release."""
import contextlib
import gzip
from hashlib import sha256
import io
import json
from pathlib import Path
import runpy
import tarfile
import tempfile
import unittest
from unittest.mock import patch

pair = runpy.run_path(str(Path(__file__).with_name("linux-https-pair.py")))
build, downloads = pair["build"], pair["downloads"]
TAG = "v1.2.3"
SOURCE = dict(sourceCommit="a"*40, sourceTree="b"*40, sourceDateEpoch=10)
SELECT = TAG + "@" + SOURCE["sourceCommit"]


def digest(data):
    return sha256(data).hexdigest()


class PairTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve() / "checkout"
        self.base, self.out = root / "bin/packages", root.parent / "candidate"
        self.receipt = self.out / pair["RECEIPT"]
        self.evidence = build.evidence_dir(root, TAG)
        self.evidence.mkdir(parents=True)
        self.names = pair["names"](TAG)
        self.inv, self.files, self.calls = {}, {}, []
        self.template = b"HTTPS template"
        for name in downloads["linux_names"](TAG) | {"SHA256SUMS"}:
            (self.base / name).write_bytes(name.encode())
        for arch in self.names:
            product, helper = (arch + " product").encode(), (arch + " helper").encode()
            self.files[arch] = {"happy": product, "happy-native": helper, "happy.service.in": self.template}
            binary = self.base / f"happy-{TAG}-linux-{arch}/happy"
            binary.parent.mkdir()
            binary.write_bytes(product)
            row = dict(**SOURCE, format="happy-native-build-verification-v2", kind="product",
                       scope="compile-and-metadata-only", command=[], environment={}, exit=0,
                       path=str(binary), sha256=digest(product), size=len(product), goVersion="fixture",
                       buildSettings={}, webDistSHA256="c"*64)
            raw = build.json_bytes(row)
            (self.evidence / (arch+"-product.json")).write_bytes(raw)
            inv = dict(format="happy-native-inventory-v1", predecessors=[], compatibilityFiles=[],
                       product=dict(sha256=digest(product), verificationSHA256=digest(raw)),
                       helper=dict(sha256=digest(helper)), payloadFiles=[], arch=arch)
            self.inv[arch] = inv
            (self.evidence / (arch+"-inventory.json")).write_bytes(build.json_bytes(inv))
        mocks = patch.multiple(build, ROOT=root, source_identity=lambda: SOURCE,
                               inventory=lambda root, tag, arch, source: self.inv[arch],
                               https_restart_inventory=self.https, build_bundle=self.bundle)
        mocks.start()
        self.addCleanup(mocks.stop)
        self.desktop = self.base / "desktop.json"
        downloads["inventory"](pair["identity"](SELECT), self.base)
        self.pin = digest(self.desktop.read_bytes())

    def https(self, root, source, inv):
        return dict(inv, payloadFiles=[dict(path="happy.service.in", size=len(self.template),
                                            sha256=digest(self.template))])

    def bundle(self, path, source, output, *, restart_v2, https):
        self.assertTrue(restart_v2 and https)
        arch = json.loads(path.read_bytes())["arch"]
        self.calls.append(arch)
        doc = dict(format="happy-native-linux-https-v2", adapterABI=2, cliProfile=pair["PROFILE"],
                   releaseId="candidate-https-v2-"+SOURCE["sourceCommit"], releaseSequence=1,
                   sourceCommit=source["sourceCommit"], sourceTree=source["sourceTree"],
                   os="linux", arch=arch, upgradeFrom=[], stateWriteCeiling=36,
                   stateReadSchemas=[*range(1, 13), *range(16, 29), *range(31, 37)])
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as archive:
            for name, data in dict(self.files[arch], **{"manifest.json": build.json_bytes(doc)}).items():
                entry = tarfile.TarInfo(name)
                entry.mode = 0o755 if name in ("happy", "happy-native") else 0o644
                entry.size = len(data)
                archive.addfile(entry, io.BytesIO(data))
        output.write_bytes(gzip.compress(buf.getvalue(), mtime=0))

    def call(self, op, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            pair["main"]([op, SELECT, *map(str, args)])
        return json.loads(out.getvalue())

    def produce(self):
        pins = self.call("build", self.pin)
        return [pins["amd64"], pins["arm64"]]

    def collect(self):
        return self.call("collect", self.pin, *self.produce(), self.out)["receiptSHA256"]

    def test_stock_producer_and_rebuild_then_detached_check(self):
        seal = self.collect()
        self.desktop.unlink()
        self.assertEqual(self.call("check", seal, self.out)["receiptSHA256"], seal)
        self.assertEqual(self.calls, ["amd64", "arm64"] * 2)
        doc = json.loads(self.receipt.read_bytes())
        self.assertEqual(doc["enrolledSchemas"], [*range(3,13), *range(16,29), *range(31,37)])
        self.assertTrue(doc["freshOnly"] and doc["sameReleaseRestartOnly"])
        self.assertFalse(any(doc[k] for k in ("upgradeAuthorized", "rollbackAuthorized", "signed",
                                              "runtimeVerified", "release")))
        self.assertEqual((self.base / "SHA256SUMS").read_bytes(), b"SHA256SUMS")

    def test_missing_or_wrong_pins(self):
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            self.call("collect", self.pin, "a"*64, self.out)
        with self.assertRaises(ValueError):
            self.call("build", "e"*64)
        a, b = self.produce()
        for pins in ((b, a), (a, a), (a, "e"*64)):
            with self.assertRaises(ValueError):
                self.call("collect", self.pin, *pins, self.out)
            self.assertFalse(self.out.exists())

    def test_wrong_source_or_frontend(self):
        with self.assertRaises(ValueError):
            pair["identity"](TAG + "@" + "d"*40)
        for field, value in (("sourceTree", "e"*40), ("webDistSHA256", "e"*64)):
            doc = json.loads(self.desktop.read_bytes())
            doc[field] = value
            self.desktop.write_bytes(build.json_bytes(doc))
            with self.assertRaises(ValueError):
                self.call("build", digest(self.desktop.read_bytes()))
            doc.update(sourceTree=SOURCE["sourceTree"])
            self.desktop.write_bytes(build.json_bytes(doc))
        self.assertEqual(self.calls, [])

    def test_missing_evidence_or_changed_default(self):
        (self.evidence / "arm64-inventory.json").unlink()
        with self.assertRaises(FileNotFoundError):
            self.call("build", self.pin)
        (self.base / "SHA256SUMS").write_bytes(b"different")
        with self.assertRaises(ValueError):
            self.call("build", self.pin)

    def test_occupied_second_archive_prevents_first(self):
        (self.base / self.names["arm64"]).write_bytes(b"keep")
        with self.assertRaises(ValueError):
            self.call("build", self.pin)
        self.assertFalse((self.base / self.names["amd64"]).exists())

    def test_preexisting_destination_and_different_strict_rebuild(self):
        pins = self.produce()
        with self.assertRaises(ValueError):
            self.call("collect", self.pin, *pins, self.base)
        self.files["arm64"]["happy"] = b"changed"
        with self.assertRaises(ValueError):
            self.call("collect", self.pin, *pins, self.out)
        self.assertFalse(self.out.exists())

    def test_transferred_pair_closed_and_no_upgrade(self):
        seal = self.collect()
        with self.assertRaises(ValueError):
            self.call("check", "d"*64, self.out)
        extra = self.out / "extra"
        extra.touch()
        with self.assertRaises(ValueError):
            self.call("check", seal, self.out)
        extra.unlink()
        doc = json.loads(self.receipt.read_bytes())
        doc["upgradeAuthorized"] = True
        original = self.receipt.read_bytes()
        self.receipt.write_bytes(build.json_bytes(doc))
        with self.assertRaises(ValueError):
            self.call("check", digest(self.receipt.read_bytes()), self.out)
        self.receipt.write_bytes(original)
        path = self.out / self.names["arm64"]
        path.write_bytes(b"altered")
        with self.assertRaises(ValueError):
            self.call("check", seal, self.out)
        path.unlink()
        with self.assertRaises(ValueError):
            self.call("check", seal, self.out)


if __name__ == "__main__":
    unittest.main()
